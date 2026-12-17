#!/bin/bash
# git-csaf-vex-gen-ci.sh — generate CSAF VEX documents from fork git history
#
# Designed for Nordix forks where release tags follow the pattern
# <upstream tag>-est-<number> (the number is digits only), e.g.:
#   v1.7.3-est-1, camel-3.14.10-est-1, kustomize/v1.24.0-est-2
# Tags such as v1.7.3-est or v1.7.3-est1 are NOT valid release tags.
#
# The script auto-resolves the upstream base tag from the release tag,
# fetches it from the upstream repo, and uses it as the scan starting point.
# CVE references are collected from three sources inside the window
# <upstream base tag> .. <release tag>:
#   1. commit messages (local git)
#   2. merged pull request titles and bodies (GitHub API)
#   3. GitHub release descriptions for tags in the window (GitHub API)
#
# The GitHub-backed scans (2 and 3) FAIL LOUDLY: if GitHub cannot be reached,
# the token is invalid, or the token lacks pull request read access, the script
# exits non-zero instead of silently producing an incomplete VEX.
#
# Scanners only apply a VEX statement when its product purl matches the purl
# they build for the package they found, so the product purl is derived from the
# project's build files (pom.xml, build.gradle, go.mod, package.json, Cargo.toml,
# pyproject.toml/setup.cfg) as of the release tag. See "Resolve products" below.
#
# Only requires: git, jq, gh, awk, sed, date (coreutils)
#
# Usage: ./git-csaf-vex-gen-ci.sh [repo-path] [product-purl] [OPTIONS]
#   repo-path:       path to the git repo (default: .)
#   product-purl:    PURL for the product (same as --product-purl)
#
# Product options (default: detect one product from the repo root):
#   --product-path DIR     directory of a shipped module, relative to the repo root
#                          (e.g. hazelcast, spring-core, api); repeatable
#   --product-purl PURL    explicit product purl, skips detection; repeatable
#   --ecosystem NAME       build system to read instead of auto-detecting:
#                          maven, gradle, golang, npm, pypi, cargo or generic
#
# Options:
#   --release-tag TAG      the fork release tag, <upstream tag>-est-<number> (e.g. v1.7.3-est-1);
#                          auto-computes the base tag by stripping -est-<number> and fetches
#                          it from upstream.
#                          Also the UPPER bound of the scan, so the VEX reflects exactly
#                          what shipped in that release, not whatever HEAD points to.
#   --since-ref REF        tag/commit to scan from (overrides --release-tag auto-detection)
#   --output-dir DIR       where to write VEX files (default: vex-output)
#   --upstream-url URL     upstream repo URL for fetching base tags (auto-detected if omitted)
#   --per-cve              also emit individual per-CVE CSAF VEX files
#
# Authentication: gh must be authenticated (GH_TOKEN or `gh auth login`). In
# GitHub Actions the token needs `contents: read` and `pull-requests: read`.

set -euo pipefail

# ─── Defaults & constants ───────────────────────────────────────────────────

OUTPUT_DIR="vex-output"
SINCE_REF=""
EST_RELEASE_TAG=""
UPSTREAM_URL=""
REPO_PATH=""
PRODUCT_PURL=""
PRODUCT_PURLS=()
PRODUCT_PATHS=()
ECOSYSTEM="auto"
PER_CVE=false

readonly PUBLISHER_NAME="EST"
readonly PUBLISHER_NS="https://github.com/Nordix"
readonly CVE_REGEX='CVE-[0-9]{4}-[0-9]{4,}'
# Release tags: <upstream tag>-est-<number>, digits only (v1.7.3-est-1, not -est or -est1)
readonly EST_TAG_REGEX='^.+-est-[0-9]+$'

# ─── Parse arguments ────────────────────────────────────────────────────────

require_value() {
  [ "$#" -ge 2 ] && [ -n "${2:-}" ] || { echo "Error: option $1 requires a value" >&2; exit 1; }
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir)    require_value "$@"; OUTPUT_DIR="$2"; shift 2 ;;
    --since-ref)     require_value "$@"; SINCE_REF="$2"; shift 2 ;;
    --release-tag)   require_value "$@"; EST_RELEASE_TAG="$2"; shift 2 ;;
    --upstream-url)  require_value "$@"; UPSTREAM_URL="$2"; shift 2 ;;
    --product-path)  require_value "$@"; PRODUCT_PATHS+=("$2"); shift 2 ;;
    --product-purl)  require_value "$@"; PRODUCT_PURLS+=("$2"); shift 2 ;;
    --ecosystem)     require_value "$@"; ECOSYSTEM="$2"; shift 2 ;;
    --per-cve)       PER_CVE=true; shift ;;
    -*)              echo "Unknown option: $1" >&2; exit 1 ;;
    *)
      if [ -z "$REPO_PATH" ]; then
        REPO_PATH="$1"
      elif [ -z "$PRODUCT_PURL" ]; then
        PRODUCT_PURL="$1"
      else
        echo "Unexpected argument: $1" >&2; exit 1
      fi
      shift ;;
  esac
done

REPO_PATH="${REPO_PATH:-.}"
[ -z "$PRODUCT_PURL" ] || PRODUCT_PURLS+=("$PRODUCT_PURL")

# ─── Validate ───────────────────────────────────────────────────────────────

case "$ECOSYSTEM" in
  auto|maven|gradle|golang|npm|pypi|cargo|generic) ;;
  *) echo "Error: unknown --ecosystem '$ECOSYSTEM' (expected maven, gradle, golang, npm, pypi, cargo or generic)" >&2; exit 1 ;;
esac

command -v jq >/dev/null 2>&1 || { echo "Error: jq not found in PATH" >&2; exit 1; }
command -v git >/dev/null 2>&1 || { echo "Error: git not found in PATH" >&2; exit 1; }
command -v gh >/dev/null 2>&1 || { echo "Error: gh not found in PATH" >&2; exit 1; }

# A supplied release tag must be <upstream tag>-est-<number>. Checked before any
# GitHub call so a malformed tag fails fast.
if [ -n "$EST_RELEASE_TAG" ] && ! [[ "$EST_RELEASE_TAG" =~ $EST_TAG_REGEX ]]; then
  echo "Error: release tag '$EST_RELEASE_TAG' is not valid; expected <upstream tag>-est-<number> (e.g. v1.7.3-est-1)" >&2
  exit 1
fi

git -C "$REPO_PATH" rev-parse --git-dir >/dev/null 2>&1 \
  || { echo "Error: $REPO_PATH is not a git repository" >&2; exit 1; }

cd "$REPO_PATH"

# Derive the GitHub org/repo slug from origin (used for gh api calls)
REPO_SLUG=$(git remote get-url origin | sed 's|.*github\.com[:/]||; s|\.git$||')
[[ "$REPO_SLUG" =~ ^[^/]+/[^/]+$ ]] \
  || { echo "Error: could not derive a GitHub owner/repo from the origin URL (got '$REPO_SLUG')" >&2; exit 1; }

# Scratch space for temp files; removed on exit.
WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT
CVE_ENTRIES_FILE="$WORK_DIR/cve-entries.ndjson"
PR_TSV="$WORK_DIR/prs.tsv"
GH_ERR="$WORK_DIR/gh.err"
: > "$CVE_ENTRIES_FILE"

# ─── GitHub access preflight ────────────────────────────────────────────────
# The PR and release scans depend on GitHub. Verify access BEFORE scanning so a
# bad token or missing permission aborts the run instead of silently yielding a
# VEX built from commit messages only.

if ! gh api "repos/${REPO_SLUG}" --jq '.full_name' >/dev/null 2>"$GH_ERR"; then
  echo "Error: cannot access GitHub repo ${REPO_SLUG} with gh:" >&2
  sed 's/^/  /' "$GH_ERR" >&2
  echo "Error: gh is not authenticated or lacks access; set GH_TOKEN or run 'gh auth login'" >&2
  exit 1
fi

if ! gh api "repos/${REPO_SLUG}/pulls?state=closed&per_page=1" >/dev/null 2>"$GH_ERR"; then
  echo "Error: cannot list pull requests for ${REPO_SLUG}:" >&2
  sed 's/^/  /' "$GH_ERR" >&2
  echo "Error: token lacks pull request read access (in Actions add 'pull-requests: read')" >&2
  exit 1
fi

# ─── Auto-detect release tag if not provided ────────────────────────────────

if [ -z "$EST_RELEASE_TAG" ] && [ -z "$SINCE_REF" ]; then
  # Find the latest release tag (exclude api/ prefixed Go module tags). Only tags
  # of the form <upstream tag>-est-<number> qualify; -est and -est1 are ignored.
  EST_RELEASE_TAG=$(git tag --sort=-creatordate | grep -v '^api/' | grep -E -- "$EST_TAG_REGEX" | head -1 || true)
  if [ -n "$EST_RELEASE_TAG" ]; then
    echo "Auto-detected release tag: $EST_RELEASE_TAG"
  else
    # Last resort: scan commits by @est.tech authors
    first_est=$(git log --author="@est.tech" --format="%H" --reverse | head -1 || true)
    if [ -n "$first_est" ]; then
      echo "No -est tag found, scanning from first @est.tech commit"
      SINCE_REF="$first_est"
    else
      echo "Error: No -est tag found, no @est.tech commits, and no --release-tag or --since-ref provided" >&2
      exit 1
    fi
  fi
fi

# The release tag must exist, otherwise the scan range is meaningless.
if [ -n "$EST_RELEASE_TAG" ]; then
  git rev-parse --verify --quiet "refs/tags/${EST_RELEASE_TAG}^{commit}" >/dev/null \
    || { echo "Error: release tag '$EST_RELEASE_TAG' not found in this repository (is the checkout shallow? use fetch-depth: 0)" >&2; exit 1; }
fi

# ─── Upstream base tag resolution ───────────────────────────────────────────

if [ -n "$EST_RELEASE_TAG" ] && [ -z "$SINCE_REF" ]; then
  # Strip the trailing -est-<number>. The tag was validated against EST_TAG_REGEX,
  # so everything after the last "-est-" is digits and the shortest "-est-*"
  # suffix is exactly that marker (names containing "-est-" earlier are kept).
  UPSTREAM_BASE_TAG="${EST_RELEASE_TAG%-est-*}"
  echo "EST release tag: $EST_RELEASE_TAG"
  echo "Computed upstream base tag: $UPSTREAM_BASE_TAG"

  # Fetch from upstream if not available locally
  if ! git rev-parse --verify --quiet "refs/tags/${UPSTREAM_BASE_TAG}" >/dev/null; then
    echo "Base tag $UPSTREAM_BASE_TAG not found locally, attempting to fetch from upstream..."

    if [ -z "$UPSTREAM_URL" ]; then
      UPSTREAM_URL=$(gh api "repos/${REPO_SLUG}" --jq '.parent.clone_url // empty' 2>/dev/null || true)
      if [ -n "$UPSTREAM_URL" ]; then
        echo "Auto-detected upstream: $UPSTREAM_URL"
      else
        echo "Warning: Could not auto-detect upstream repo URL" >&2
        echo "  Use --upstream-url to specify it manually" >&2
      fi
    fi

    if [ -n "$UPSTREAM_URL" ]; then
      git remote get-url upstream >/dev/null 2>&1 || git remote add upstream "$UPSTREAM_URL"
      git fetch upstream "refs/tags/${UPSTREAM_BASE_TAG}:refs/tags/${UPSTREAM_BASE_TAG}" 2>/dev/null \
        && echo "Fetched tag $UPSTREAM_BASE_TAG from upstream" \
        || echo "Warning: Could not fetch tag $UPSTREAM_BASE_TAG from upstream" >&2
    fi
  fi

  if git rev-parse --verify --quiet "refs/tags/${UPSTREAM_BASE_TAG}" >/dev/null; then
    SINCE_REF="$UPSTREAM_BASE_TAG"
    echo "Using base tag as since-ref: $SINCE_REF"
  else
    echo "Error: Upstream base tag $UPSTREAM_BASE_TAG not available locally or from upstream" >&2
    exit 1
  fi
fi

# ─── Resolve products ──────────────────────────────────────────────────────
# A scanner applies a VEX statement only when the product purl matches the purl
# it builds for the package it found: same type, namespace, name and version
# (Grype compares the full purl string). So the purl is read from the build
# files as of the release tag, the same way the package is published:
#   maven   pkg:maven/<groupId>/<artifactId>@<version>      (pom.xml)
#   gradle  pkg:maven/<group>/<project name>@<version>       (build.gradle[.kts])
#   golang  pkg:golang/<module path>@v<tag version>          (go.mod)
#   npm     pkg:npm/<name>@<version>                         (package.json)
#   pypi    pkg:pypi/<normalised name>@<version>             (pyproject.toml, setup.cfg)
#   cargo   pkg:cargo/<name>@<version>                       (Cargo.toml)
#   generic pkg:generic/<repo name>@<release tag>            (fallback; scanners rarely match it)

# Name used in the document title and tracking ID (never contains a slash)
PRODUCT_NAME=$(basename "$(git remote get-url origin 2>/dev/null | sed 's|\.git$||')")
PRODUCT_VERSION="${EST_RELEASE_TAG:-${SINCE_REF}}"
VENDOR_NAME="$PUBLISHER_NAME"

# Build files are read at the release tag, not from the working tree
TREE_REF="${EST_RELEASE_TAG:-HEAD}"

# Version taken from the release tag: path prefix and leading non-digits removed
# (v5.2.5-est-1 -> 5.2.5-est-1, camel-3.14.10-est-1 -> 3.14.10-est-1,
#  kustomize/v1.24.0-est-2 -> 1.24.0-est-2)
TAG_VERSION=""
if [ -n "$EST_RELEASE_TAG" ]; then
  TAG_VERSION="${EST_RELEASE_TAG##*/}"
  [[ "$TAG_VERSION" =~ ^[^0-9]*([0-9].*)$ ]] && TAG_VERSION="${BASH_REMATCH[1]}"
fi

git_has()  { git cat-file -e "${TREE_REF}:$1" 2>/dev/null; }
git_file() { git show "${TREE_REF}:$1" 2>/dev/null; }

# Prints groupId, artifactId, version and packaging (tab separated) of the pom on
# stdin. groupId and version fall back to <parent>; ${prop} references are
# resolved from the pom's own <properties>.
pom_coords() {
  awk 'BEGIN { RS = "<"; depth = 0; incomment = 0 }
  {
    if (incomment) { if (index($0, "-->")) incomment = 0; next }
    if (substr($0, 1, 3) == "!--") { if (!index($0, "-->")) incomment = 1; next }
    c = substr($0, 1, 1)
    if (c == "?" || c == "!") next
    gt = index($0, ">"); if (!gt) next
    tag = substr($0, 1, gt - 1); text = substr($0, gt + 1)
    if (substr(tag, 1, 1) == "/") { depth--; next }
    selfclose = (substr(tag, length(tag)) == "/")
    sub(/[ \t\r\n\/].*$/, "", tag)
    depth++; path[depth] = tag
    gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", text)
    if (path[1] == "project") {
      if (depth == 2) own[tag] = text
      else if (depth == 3 && path[2] == "parent") parent[tag] = text
      else if (depth == 3 && path[2] == "properties") props[tag] = text
    }
    if (selfclose) depth--
  }
  function resolve(s,   i, k, n) {
    for (i = 0; i < 5 && match(s, /\$\{[^}]+\}/); i++) {
      k = substr(s, RSTART + 2, RLENGTH - 3)
      if (k in props) n = props[k]
      else if (k == "project.parent.version" || k == "parent.version") n = parent["version"]
      else break
      s = substr(s, 1, RSTART - 1) n substr(s, RSTART + RLENGTH)
    }
    return s
  }
  END {
    g = (own["groupId"] != "") ? own["groupId"] : parent["groupId"]
    v = (own["version"] != "") ? own["version"] : parent["version"]
    p = (own["packaging"] != "") ? own["packaging"] : "jar"
    printf "%s\t%s\t%s\t%s\n", resolve(g), resolve(own["artifactId"]), resolve(v), p
  }'
}

# Value of `key=value` in a properties file on stdin
prop_get() {
  sed -n -E "s/^[[:space:]]*$1[[:space:]]*[=:][[:space:]]*//p" | tr -d '\r' | tail -1
}

# Literal value of `key = 'x'` / `key = "x"` in a Gradle build script on stdin
gradle_get() {
  sed -n -E "s/^[[:space:]]*(project\.)?$1[[:space:]]*=[[:space:]]*['\"]([^'\"\$]+)['\"].*/\2/p" | head -1
}

# Literal string value of `key = "x"` inside [section] of a TOML/INI file on stdin
section_get() {
  awk -v sec="$1" -v key="$2" '
    /^[[:space:]]*\[/ { s = $0; gsub(/^[[:space:]]*\[+|\]+[[:space:]]*$/, "", s); insec = (s == sec); next }
    insec && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" {
      v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*(#.*)?$/, "", v)
      if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2)
      print v; exit
    }'
}

# Uses the build file version unless it is missing or not a release version
# (SNAPSHOT, unresolved ${...}, attr:/dynamic), in which case the release tag
# version is used. Prints the chosen version.
pick_version() {
  local label="$1" build_version="$2"
  if [ -n "$build_version" ] && [[ "$build_version" != *'${'* ]] \
     && [[ "$build_version" != *-SNAPSHOT ]] && [[ "$build_version" != attr:* ]]; then
    if [ -n "$TAG_VERSION" ] && [ "$build_version" != "$TAG_VERSION" ]; then
      echo "Warning: $label version '$build_version' differs from release tag version '$TAG_VERSION'; using '$build_version'" >&2
    fi
    echo "$build_version"
  elif [ -n "$TAG_VERSION" ]; then
    [ -z "$build_version" ] || echo "Note: $label version '$build_version' is not a release version; using release tag version '$TAG_VERSION'" >&2
    echo "$TAG_VERSION"
  else
    echo "Error: cannot determine a release version for $label; use --release-tag or --product-purl" >&2
    return 1
  fi
}

detect_ecosystem() {
  local d="$1"
  if   git_has "${d}pom.xml"; then echo maven
  elif git_has "${d}build.gradle" || git_has "${d}build.gradle.kts" \
       || git_has "${d}settings.gradle" || git_has "${d}settings.gradle.kts"; then echo gradle
  elif git_has "${d}go.mod"; then echo golang
  elif git_has "${d}Cargo.toml"; then echo cargo
  elif git_has "${d}package.json"; then echo npm
  elif git_has "${d}pyproject.toml" || git_has "${d}setup.cfg" || git_has "${d}setup.py"; then echo pypi
  else echo generic
  fi
}

# Prints the product purl(s) for the module in directory $1 ("" = repo root).
resolve_purls() {
  local dir="$1" d="" label eco
  [ -z "$dir" ] || d="${dir}/"
  label="${dir:-repo root}"

  if [ -n "$dir" ] && [ "$(git cat-file -t "${TREE_REF}:${dir}" 2>/dev/null)" != tree ]; then
    echo "Error: --product-path '$dir' is not a directory at ${TREE_REF}" >&2; return 1
  fi

  eco="$ECOSYSTEM"
  if [ "$eco" = auto ]; then
    eco=$(detect_ecosystem "$d")
    # Gradle subprojects are often configured entirely from the root build
    # (no build file of their own), so inherit the root's build system.
    [ "$eco" != generic ] || [ -z "$dir" ] || eco=$(detect_ecosystem "")
  fi

  local group="" name="" version="" packaging="" settings="" build="" lower
  case "$eco" in
    maven)
      git_has "${d}pom.xml" || { echo "Error: no pom.xml in $label at ${TREE_REF}" >&2; return 1; }
      IFS=$'\t' read -r group name version packaging < <(git_file "${d}pom.xml" | pom_coords)
      if [ "$packaging" = pom ]; then
        echo "Error: $label pom.xml (${group}:${name}) has packaging 'pom', so it is a parent/aggregator that scanners never report." >&2
        echo "  Pass --product-path for each shipped module (e.g. --product-path hazelcast), or --product-purl." >&2
        return 1
      fi
      [ -n "$group" ] && [ -n "$name" ] \
        || { echo "Error: could not read groupId/artifactId from ${d}pom.xml" >&2; return 1; }
      [[ "$group$name" != *'${'* ]] \
        || { echo "Error: unresolved property in ${group}:${name} (${d}pom.xml); use --product-purl" >&2; return 1; }
      version=$(pick_version "$label (maven)" "$version") || return 1
      echo "pkg:maven/${group}/${name}@${version}"
      ;;
    gradle)
      # Module build file: build.gradle[.kts], or <dir name>.gradle[.kts] (e.g. Spring)
      build=""
      if [ -n "$dir" ]; then
        build=$(git_file "${d}build.gradle"; git_file "${d}build.gradle.kts"
                git_file "${d}$(basename "$dir").gradle"; git_file "${d}$(basename "$dir").gradle.kts")
      fi
      settings=$(git_file "settings.gradle"; git_file "settings.gradle.kts")
      if [ -z "$dir" ] && grep -qE '^[[:space:]]*include[[:space:](]' <<< "$settings"; then
        echo "Error: $label is a multi-project Gradle build; pass --product-path for each shipped module (e.g. --product-path spring-core), or --product-purl." >&2
        return 1
      fi
      # group/version: module build file, module gradle.properties, then the root ones
      group=$(gradle_get group <<< "$build")
      [ -n "$group" ] || group=$(git_file "${d}gradle.properties" | prop_get group)
      [ -n "$group" ] || group=$( { git_file build.gradle; git_file build.gradle.kts; } | gradle_get group)
      [ -n "$group" ] || group=$(git_file gradle.properties | prop_get group)
      version=$(gradle_get version <<< "$build")
      [ -n "$version" ] || version=$(git_file "${d}gradle.properties" | prop_get version)
      [ -n "$version" ] || version=$( { git_file build.gradle; git_file build.gradle.kts; } | gradle_get version)
      [ -n "$version" ] || version=$(git_file gradle.properties | prop_get version)
      # artifact name: archivesName override, else the project (directory) name
      name=$(gradle_get 'archives(Base)?Name' <<< "$build" | sed -E 's/^[^A-Za-z0-9]*//')
      if [ -z "$name" ]; then
        if [ -n "$dir" ]; then name=$(basename "$dir")
        else name=$(gradle_get rootProject.name <<< "$settings"); name="${name:-$PRODUCT_NAME}"
        fi
      fi
      [ -n "$group" ] || { echo "Error: could not find the Gradle 'group' for $label; use --product-purl" >&2; return 1; }
      version=$(pick_version "$label (gradle)" "$version") || return 1
      echo "pkg:maven/${group}/${name}@${version}"
      ;;
    golang)
      git_has "${d}go.mod" || { echo "Error: no go.mod in $label at ${TREE_REF}" >&2; return 1; }
      name=$(git_file "${d}go.mod" | sed -n -E 's/^module[[:space:]]+"?([^"[:space:]]+)"?.*/\1/p' | head -1)
      [ -n "$name" ] || { echo "Error: no module line in ${d}go.mod" >&2; return 1; }
      # Go module versions are the git tag (minus any module directory prefix)
      [ -n "$TAG_VERSION" ] || { echo "Error: Go module version comes from the release tag; use --release-tag or --product-purl" >&2; return 1; }
      echo "pkg:golang/${name}@v${TAG_VERSION}"
      # Trivy lowercases Go module paths, Syft/Grype keep the case: emit both if they differ
      lower=$(tr '[:upper:]' '[:lower:]' <<< "$name")
      [ "$lower" = "$name" ] || echo "pkg:golang/${lower}@v${TAG_VERSION}"
      ;;
    npm)
      git_has "${d}package.json" || { echo "Error: no package.json in $label at ${TREE_REF}" >&2; return 1; }
      IFS=$'\t' read -r name version < <(git_file "${d}package.json" | jq -r '[.name // "", .version // ""] | @tsv')
      [ -n "$name" ] || { echo "Error: no name in ${d}package.json" >&2; return 1; }
      version=$(pick_version "$label (npm)" "$version") || return 1
      # A scoped name (@scope/pkg) becomes namespace %40scope
      echo "pkg:npm/${name/#@/%40}@${version}"
      ;;
    pypi)
      if git_has "${d}pyproject.toml"; then
        name=$(git_file "${d}pyproject.toml" | section_get project name)
        version=$(git_file "${d}pyproject.toml" | section_get project version)
      fi
      if [ -z "$name" ] && git_has "${d}setup.cfg"; then
        name=$(git_file "${d}setup.cfg" | section_get metadata name)
        version=$(git_file "${d}setup.cfg" | section_get metadata version)
      fi
      if [ -z "$name" ] && git_has "${d}setup.py"; then
        name=$(git_file "${d}setup.py" | sed -n -E "s/^[[:space:]]*name[[:space:]]*=[[:space:]]*['\"]([^'\"]+)['\"].*/\1/p" | head -1)
      fi
      [ -n "$name" ] || { echo "Error: could not read a static package name for $label (pyproject.toml/setup.cfg/setup.py); use --product-purl" >&2; return 1; }
      version=$(pick_version "$label (pypi)" "$version") || return 1
      # PyPI names are case-insensitive and treat _ and . like -
      name=$(tr '[:upper:]_.' '[:lower:]--' <<< "$name")
      echo "pkg:pypi/${name}@${version}"
      ;;
    cargo)
      git_has "${d}Cargo.toml" || { echo "Error: no Cargo.toml in $label at ${TREE_REF}" >&2; return 1; }
      name=$(git_file "${d}Cargo.toml" | section_get package name)
      [ -n "$name" ] || { echo "Error: ${d}Cargo.toml has no [package] (a workspace root?); pass --product-path for each shipped crate" >&2; return 1; }
      version=$(git_file "${d}Cargo.toml" | section_get package version)
      # `version.workspace = true` inherits [workspace.package] from the root Cargo.toml
      if [ -z "$version" ] && [ "$(git_file "${d}Cargo.toml" | section_get package 'version\.workspace')" = true ]; then
        version=$(git_file Cargo.toml | section_get workspace.package version)
      fi
      version=$(pick_version "$label (cargo)" "$version") || return 1
      echo "pkg:cargo/${name}@${version}"
      ;;
    generic)
      echo "Warning: no supported build file in $label; using a pkg:generic purl, which scanners rarely report. Consider --product-purl." >&2
      name="${dir:+$(basename "$dir")}"
      echo "pkg:generic/${name:-$PRODUCT_NAME}@${PRODUCT_VERSION}"
      ;;
  esac
}

if [ "${#PRODUCT_PURLS[@]}" -eq 0 ] && [ "${#PRODUCT_PATHS[@]}" -eq 0 ]; then
  PRODUCT_PATHS=("")
fi
for path in ${PRODUCT_PATHS[@]+"${PRODUCT_PATHS[@]}"}; do
  path="${path#./}"; path="${path%/}"; [ "$path" != . ] || path=""
  resolved=$(resolve_purls "$path") || exit 1
  while IFS= read -r p; do PRODUCT_PURLS+=("$p"); done <<< "$resolved"
done

# A purl without a version matches every version, so a "fixed" claim would also
# hide the CVE in vulnerable upstream releases.
for p in "${PRODUCT_PURLS[@]}"; do
  [[ "$p" =~ ^pkg:[a-z][a-z0-9.+-]*/[^@]+@[^@?#]+([?#].*)?$ ]] \
    || { echo "Error: product purl '$p' is not of the form pkg:<type>/<name>@<version>" >&2; exit 1; }
done

# Products as a JSON array of {id, name, version, purl}; de-duplicated, IDs in order
PRODUCTS_JSON=$(printf '%s\n' "${PRODUCT_PURLS[@]}" | awk '!seen[$0]++' | jq -R -s -c '
  split("\n") | map(select(length > 0)) | to_entries | map({
    id: ("CSAFPID-" + ((.key + 1) | tostring | ("000" + .)[-4:])),
    purl: .value,
    name: (.value | sub("^pkg:[^/]+/"; "") | sub("[@?#].*$"; "") | split("/") | last),
    version: (.value | sub("^[^@]*@"; "") | sub("[?#].*$"; ""))
  })')
PRODUCT_IDS_JSON=$(jq -c 'map(.id)' <<< "$PRODUCTS_JSON")
echo "Products:"
jq -r '.[] | "   \(.id) \(.purl)"' <<< "$PRODUCTS_JSON"

# ─── Helper: record CVE ────────────────────────────────────────────────────

# CVE -> first source that reported it (earliest source wins)
declare -A CVE_MAP=()

record_cve() {
  local cve="$1" source="$2" note="$3" remediation="$4"

  if [ -n "${CVE_MAP[$cve]:-}" ]; then
    return 0
  fi

  CVE_MAP[$cve]="$source"
  jq -n --compact-output \
    --arg cve "$cve" \
    --arg commit "$source" \
    --arg note "$note" \
    --arg remediation "$remediation" \
    --argjson ids "$PRODUCT_IDS_JSON" \
    '{
      cve: $cve,
      commit: $commit,
      notes: [{category: "description", text: $note}],
      product_status: {fixed: $ids},
      remediations: [{category: "vendor_fix", details: $remediation, product_ids: $ids}]
    }' >> "$CVE_ENTRIES_FILE"
  echo "   $cve ($source)"
}

# ─── Determine commit range ────────────────────────────────────────────────

# Bound the scan on the release tag when one is known, so the VEX reflects
# exactly what shipped in that release rather than whatever HEAD points to.
# Falls back to HEAD only when scanning from a bare --since-ref with no tag.
UPPER_REF="${EST_RELEASE_TAG:-HEAD}"

# Normally we scan SINCE_REF^..UPPER_REF so the SINCE_REF commit itself is
# included. If SINCE_REF is a root commit it has no parent, so "SINCE_REF^" is
# invalid and would abort the script under `set -e`. Fall back to the full
# UPPER_REF history in that case (which still includes the root commit).
if git rev-parse --verify --quiet "${SINCE_REF}^" >/dev/null 2>&1; then
  LOG_RANGE="${SINCE_REF}^..${UPPER_REF}"
else
  LOG_RANGE="$UPPER_REF"
fi

# ─── Scan commit messages for CVEs ─────────────────────────────────────────

echo "Scanning commits ${SINCE_REF:-first EST commit}..${UPPER_REF}"

# Single-pass: extract all CVE mentions with their commit hash and message
# (earliest commit wins due to --reverse)
while IFS= read -r -d '' line; do
  # git log emits "\0\n" between records, so every record after the first
  # arrives with a leading newline. Strip leading whitespace before parsing.
  line="${line#"${line%%[![:space:]]*}"}"
  [ -n "$line" ] || continue
  commit_hash="${line%% *}"
  rest="${line#* }"
  cve_matches=$(echo "$rest" | grep -oE "$CVE_REGEX" || true)
  for cve in $cve_matches; do
    commit_msg=$(echo "$rest" | head -1)
    record_cve "$cve" "${commit_hash:0:12}" \
      "Fixed via commit ${commit_hash:0:12}: ${commit_msg}" \
      "Update to ${PRODUCT_NAME} ${PRODUCT_VERSION} or later (fork commit ${commit_hash:0:12})"
  done
done < <(git log "$LOG_RANGE" --reverse --format="%H %s %b%x00")

# ─── Scan pull requests for CVEs ───────────────────────────────────────────

echo "Scanning merged pull requests between ${SINCE_REF} and ${UPPER_REF}..."

# Set of commits in range, used to decide whether a PR landed in this release.
declare -A RANGE_SHAS=()
while IFS= read -r sha; do
  [ -n "$sha" ] && RANGE_SHAS["$sha"]=1
done < <(git rev-list "$LOG_RANGE")

if [ "${#RANGE_SHAS[@]}" -eq 0 ]; then
  echo "Warning: no commits in range $LOG_RANGE; skipping PR scan" >&2
else
  # Fetch every closed PR. Any failure aborts: a partial or empty PR list would
  # silently under-report CVEs.
  if ! gh api --paginate "repos/${REPO_SLUG}/pulls?state=closed&per_page=100" \
      --jq '.[]
            | select(.merged_at != null)
            | [ (.number|tostring),
                (.merge_commit_sha // ""),
                (.title | gsub("[\n\r\t]"; " ")),
                ((.title + " " + (.body // "")) | gsub("[\n\r\t]"; " ")) ]
            | @tsv' > "$PR_TSV" 2>"$GH_ERR"; then
    echo "Error: failed to list pull requests for ${REPO_SLUG}:" >&2
    sed 's/^/  /' "$GH_ERR" >&2
    echo "Error: PR scan could not complete; refusing to write an incomplete VEX" >&2
    exit 1
  fi

  # Only merged PRs (filtered above): an open or closed-unmerged PR still
  # exposes a merge_commit_sha, and treating one as "fixed" would be a false
  # VEX claim.
  while IFS=$'\t' read -r pr_num pr_sha pr_title pr_text; do
    [ -n "${pr_num:-}" ] || continue
    # Skip PRs whose merge commit is not part of this release range
    [ -n "${RANGE_SHAS[${pr_sha:-}]:-}" ] || continue

    pr_cves=$(echo "$pr_text" | grep -oE "$CVE_REGEX" || true)
    for cve in $pr_cves; do
      record_cve "$cve" "pr:${pr_num}" \
        "Fixed via PR #${pr_num} (commit ${pr_sha:0:12}): ${pr_title}" \
        "Update to ${PRODUCT_NAME} ${PRODUCT_VERSION} or later (fork PR #${pr_num}, commit ${pr_sha:0:12})"
    done
  done < "$PR_TSV"
fi

# ─── Scan release descriptions for CVEs ────────────────────────────────────

echo "Scanning release descriptions between ${SINCE_REF} and ${UPPER_REF}..."

# Tags reachable from UPPER_REF but not from SINCE_REF (tags in our range)
TAGS_IN_RANGE=$(git tag --merged "$UPPER_REF" --no-merged "$SINCE_REF")

if [ -n "$TAGS_IN_RANGE" ]; then
  while IFS= read -r tag; do
    if release_body=$(gh api "repos/${REPO_SLUG}/releases/tags/${tag}" --jq '.body // empty' 2>"$GH_ERR"); then
      :
    elif grep -qiE 'HTTP 404|Not Found' "$GH_ERR"; then
      # A tag without a GitHub release is normal; nothing to scan.
      continue
    else
      echo "Error: failed to read release for tag ${tag}:" >&2
      sed 's/^/  /' "$GH_ERR" >&2
      echo "Error: release scan could not complete; refusing to write an incomplete VEX" >&2
      exit 1
    fi
    [ -n "$release_body" ] || continue

    release_cves=$(echo "$release_body" | grep -oE "$CVE_REGEX" || true)
    for cve in $release_cves; do
      record_cve "$cve" "release:$tag" \
        "Referenced in release ${tag}" \
        "Update to ${PRODUCT_NAME} ${PRODUCT_VERSION} or later (see release ${tag})"
    done
  done <<< "$TAGS_IN_RANGE"
fi

cve_count="${#CVE_MAP[@]}"

if [ "$cve_count" -eq 0 ]; then
  echo "No CVE references found in commits, pull requests or releases" >&2
  exit 0
fi

echo "Found $cve_count CVEs"

# ─── Timestamps & IDs ──────────────────────────────────────────────────────

NOW_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
TODAY=$(date -u +"%Y-%m-%d")
TRACKING_ID="nordix-${PRODUCT_NAME}-vex-${TODAY}"

# ─── Helper: build CSAF VEX document wrapper ───────────────────────────────

build_csaf_doc() {
  local title="$1"
  local tracking_id="$2"
  local vulns_json="$3"

  jq -n \
    --arg title "$title" \
    --arg tracking_id "$tracking_id" \
    --arg now "$NOW_ISO" \
    --arg pub_name "$PUBLISHER_NAME" \
    --arg pub_ns "$PUBLISHER_NS" \
    --arg vendor "$VENDOR_NAME" \
    --argjson products "$PRODUCTS_JSON" \
    --argjson vulns "$vulns_json" \
    '{
      document: {
        category: "csaf_vex",
        csaf_version: "2.0",
        title: $title,
        publisher: {
          category: "vendor",
          name: $pub_name,
          namespace: $pub_ns
        },
        tracking: {
          id: $tracking_id,
          initial_release_date: $now,
          current_release_date: $now,
          status: "final",
          version: "1",
          revision_history: [{date: $now, number: "1", summary: "Initial VEX statement"}]
        },
        distribution: {tlp: {label: "WHITE"}}
      },
      product_tree: {
        branches: [{
          category: "vendor",
          name: $vendor,
          branches: [$products[] | {
            category: "product_name",
            name: .name,
            branches: [{
              category: "product_version",
              name: .version,
              product: {
                name: "\($vendor) \(.name) \(.version)",
                product_id: .id,
                product_identification_helper: {purl: .purl}
              }
            }]
          }]
        }]
      },
      vulnerabilities: $vulns
    }'
}

# ─── Generate output ───────────────────────────────────────────────────────

mkdir -p "$OUTPUT_DIR"

# Build combined vulnerabilities array from newline-delimited JSON (single jq call)
VULNS_JSON=$(jq -s '[.[] | del(.commit)]' "$CVE_ENTRIES_FILE")

COMBINED_FILE="$OUTPUT_DIR/combined.csaf.json"
build_csaf_doc \
  "VEX for ${PRODUCT_NAME} ${PRODUCT_VERSION} (Nordix fork)" \
  "$TRACKING_ID" \
  "$VULNS_JSON" > "$COMBINED_FILE"

if [ "$PER_CVE" = true ]; then
  while IFS= read -r entry; do
    cve=$(echo "$entry" | jq -r '.cve')
    vuln_json=$(echo "$entry" | jq '[del(.commit)]')
    build_csaf_doc \
      "VEX: ${cve} fixed in ${PRODUCT_NAME} (Nordix fork)" \
      "nordix-${PRODUCT_NAME}-${cve}-${TODAY}" \
      "$vuln_json" > "$OUTPUT_DIR/${cve}.csaf.json"
  done < "$CVE_ENTRIES_FILE"
fi

# ─── Summary ───────────────────────────────────────────────────────────────

echo ""
echo "Combined CSAF VEX: $COMBINED_FILE"
echo "  Vulnerabilities: $cve_count"
jq -r '.[] | "  Product: \(.purl)"' <<< "$PRODUCTS_JSON"
echo "  Tracking ID: $TRACKING_ID"

if [ "$PER_CVE" = true ]; then
  per_cve_count=$(find "$OUTPUT_DIR" -name "CVE-*.csaf.json" | wc -l)
  echo "  Per-CVE files: $per_cve_count"
fi
