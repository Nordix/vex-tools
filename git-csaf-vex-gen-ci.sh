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
# pyproject.toml/setup.cfg) as of the release tag. That logic lives in purl.sh,
# which must sit next to this script.
#
# Only requires: git, jq, gh, awk, sed, date (coreutils)
#
# Usage: ./git-csaf-vex-gen-ci.sh [repo-path] [product-purl] [OPTIONS]
#   repo-path:       path to the git repo (default: .)
#   product-purl:    PURL for the product (same as --product-purl)
#
# Products: by default each CVE is marked fixed in the modules its fix commits
# changed (the nearest pom.xml, build.gradle, go.mod, ... above each changed
# file). Test, doc and CI files are ignored. CVEs whose fixes only touch
# build-wide files (e.g. a dependency bump in a parent pom) or that have no fix
# commit fall back to --fallback-path, else to the repo root if it is a shipped
# module, else the run fails.
#   --product-path DIR     directory of a shipped module, relative to the repo root
#                          (e.g. hazelcast, spring-core, api); repeatable. Overrides
#                          detection: every CVE is marked fixed in these products.
#   --product-purl PURL    explicit product purl; repeatable. Overrides detection
#                          like --product-path.
#   --fallback-path DIR    module directory for CVEs whose fix commits don't
#                          identify a module; repeatable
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

# Product purl resolution and fix-commit -> module mapping
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=purl.sh
source "$SCRIPT_DIR/purl.sh"

# ─── Defaults & constants ───────────────────────────────────────────────────

OUTPUT_DIR="vex-output"
SINCE_REF=""
EST_RELEASE_TAG=""
UPSTREAM_URL=""
REPO_PATH=""
PRODUCT_PURL=""
PRODUCT_PURLS=()
PRODUCT_PATHS=()
FALLBACK_PATHS=()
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
    --fallback-path) require_value "$@"; FALLBACK_PATHS+=("$2"); shift 2 ;;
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

validate_ecosystem "$ECOSYSTEM" || exit 1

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
# Product purls are read from the build files at the release tag (see purl.sh).
# Unless --product-path/--product-purl is given, products are chosen per CVE
# after the scan, from the modules its fix commits changed.

# Name used in the document title and tracking ID (never contains a slash)
PRODUCT_NAME=$(basename "$(git remote get-url origin 2>/dev/null | sed 's|\.git$||')")
PRODUCT_VERSION="${EST_RELEASE_TAG:-${SINCE_REF}}"
VENDOR_NAME="$PUBLISHER_NAME"

purl_init
index_modules

# Explicit products apply to every CVE
OVERRIDE_IDS=""
if [ "${#PRODUCT_PATHS[@]}" -gt 0 ] || [ "${#PRODUCT_PURLS[@]}" -gt 0 ]; then
  REG_IDS=()
  for dir in ${PRODUCT_PATHS[@]+"${PRODUCT_PATHS[@]}"}; do register_dir "$dir" || exit 1; done
  for p in ${PRODUCT_PURLS[@]+"${PRODUCT_PURLS[@]}"}; do register_purl "$p" || exit 1; done
  OVERRIDE_IDS=$(ids_json)
  [ "${#FALLBACK_PATHS[@]}" -eq 0 ] \
    || echo "Warning: --fallback-path is ignored when --product-path or --product-purl is given" >&2
  echo "Products (applied to every CVE):"
  products_json | jq -r '.[] | "   \(.id) \(.purl)"'
fi

# Check fallback modules now, so a bad path fails before the GitHub scans
for dir in ${FALLBACK_PATHS[@]+"${FALLBACK_PATHS[@]}"}; do load_dir_purls "$dir" || exit 1; done

# ─── Helper: record CVE ────────────────────────────────────────────────────

# CVE -> first source that reported it (earliest source wins)
declare -A CVE_MAP=()
# CVE -> fix commit SHAs from every source that named it (space separated)
declare -A CVE_SHAS=()

record_cve() {
  local cve="$1" source="$2" note="$3" remediation="$4" sha="${5:-}"

  [ -z "$sha" ] || CVE_SHAS[$cve]="${CVE_SHAS[$cve]:-} $sha"

  if [ -n "${CVE_MAP[$cve]:-}" ]; then
    return 0
  fi

  CVE_MAP[$cve]="$source"
  jq -n --compact-output \
    --arg cve "$cve" \
    --arg commit "$source" \
    --arg note "$note" \
    --arg remediation "$remediation" \
    '{
      cve: $cve,
      commit: $commit,
      notes: [{category: "description", text: $note}],
      remediations: [{category: "vendor_fix", details: $remediation}]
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
      "Update to ${PRODUCT_NAME} ${PRODUCT_VERSION} or later (fork commit ${commit_hash:0:12})" \
      "$commit_hash"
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
        "Update to ${PRODUCT_NAME} ${PRODUCT_VERSION} or later (fork PR #${pr_num}, commit ${pr_sha:0:12})" \
        "$pr_sha"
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

# ─── Assign products to CVEs ───────────────────────────────────────────────

ASSIGNED_FILE="$WORK_DIR/cve-assigned.ndjson"
: > "$ASSIGNED_FILE"

if [ -n "$OVERRIDE_IDS" ]; then
  jq -c --argjson ids "$OVERRIDE_IDS" \
    '.product_status = {fixed: $ids} | .remediations[0].product_ids = $ids' \
    "$CVE_ENTRIES_FILE" > "$ASSIGNED_FILE"
else
  # Fallback for CVEs whose fix commits don't identify a module: --fallback-path,
  # else the repo root when it is itself a shipped module.
  FALLBACK_DIRS=(${FALLBACK_PATHS[@]+"${FALLBACK_PATHS[@]}"})
  if [ "${#FALLBACK_DIRS[@]}" -eq 0 ] && ! module_is_aggregator .; then
    FALLBACK_DIRS=(.)
  fi

  echo "Mapping fix commits to modules..."
  unresolved=()
  while IFS= read -r entry; do
    cve=$(jq -r '.cve' <<< "$entry")
    read -r -a shas <<< "${CVE_SHAS[$cve]:-}"
    map_commits_to_modules ${shas[@]+"${shas[@]}"}

    REG_IDS=()
    if [ "${#MAPPED_DIRS[@]}" -gt 0 ]; then
      for dir in "${MAPPED_DIRS[@]}"; do register_dir "$dir" || exit 1; done
      for p in ${DEP_PURLS[@]+"${DEP_PURLS[@]}"}; do register_purl "$p" || exit 1; done
      how="changed modules: ${MAPPED_DIRS[*]}${MAP_NOTE:+; $MAP_NOTE}"
      [ "${#DEP_PURLS[@]}" -eq 0 ] || how="$how; fork dependencies: ${DEP_PURLS[*]##*/}"
    elif [ "${#FALLBACK_DIRS[@]}" -gt 0 ]; then
      for dir in "${FALLBACK_DIRS[@]}"; do register_dir "$dir" || exit 1; done
      how="fallback ${FALLBACK_DIRS[*]} (${MAP_NOTE})"
    else
      unresolved+=("$cve: $MAP_NOTE")
      continue
    fi
    ids=$(ids_json)
    echo "   $cve -> $(jq -r 'join(" ")' <<< "$ids") ($how)"
    jq -c --argjson ids "$ids" \
      '.product_status = {fixed: $ids} | .remediations[0].product_ids = $ids' \
      <<< "$entry" >> "$ASSIGNED_FILE"
  done < "$CVE_ENTRIES_FILE"

  if [ "${#unresolved[@]}" -gt 0 ]; then
    echo "Error: cannot tell which shipped module fixes these CVEs:" >&2
    printf '  %s\n' "${unresolved[@]}" >&2
    echo "  Pass --fallback-path DIR for the module(s) they apply to (e.g. --fallback-path hazelcast)," >&2
    echo "  or --product-path / --product-purl to set the products for every CVE." >&2
    exit 1
  fi
fi

PRODUCTS_JSON=$(products_json)
echo "Products:"
jq -r '.[] | "   \(.id) \(.purl)"' <<< "$PRODUCTS_JSON"

# ─── Timestamps & IDs ──────────────────────────────────────────────────────

NOW_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
TODAY=$(date -u +"%Y-%m-%d")
TRACKING_ID="nordix-${PRODUCT_NAME}-vex-${TODAY}"

# ─── Helper: build CSAF VEX document wrapper ───────────────────────────────

build_csaf_doc() {
  local title="$1"
  local tracking_id="$2"
  local vulns_json="$3"
  local products="${4:-$PRODUCTS_JSON}"

  jq -n \
    --arg title "$title" \
    --arg tracking_id "$tracking_id" \
    --arg now "$NOW_ISO" \
    --arg pub_name "$PUBLISHER_NAME" \
    --arg pub_ns "$PUBLISHER_NS" \
    --arg vendor "$VENDOR_NAME" \
    --argjson products "$products" \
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
VULNS_JSON=$(jq -s '[.[] | del(.commit)]' "$ASSIGNED_FILE")

COMBINED_FILE="$OUTPUT_DIR/combined.csaf.json"
build_csaf_doc \
  "VEX for ${PRODUCT_NAME} ${PRODUCT_VERSION} (Nordix fork)" \
  "$TRACKING_ID" \
  "$VULNS_JSON" > "$COMBINED_FILE"

if [ "$PER_CVE" = true ]; then
  while IFS= read -r entry; do
    cve=$(echo "$entry" | jq -r '.cve')
    vuln_json=$(echo "$entry" | jq '[del(.commit)]')
    # Only the products this CVE is fixed in
    cve_products=$(jq -c --argjson ids "$(echo "$entry" | jq -c '.product_status.fixed')" \
      'map(select(.id as $i | $ids | index($i)))' <<< "$PRODUCTS_JSON")
    build_csaf_doc \
      "VEX: ${cve} fixed in ${PRODUCT_NAME} (Nordix fork)" \
      "nordix-${PRODUCT_NAME}-${cve}-${TODAY}" \
      "$vuln_json" "$cve_products" > "$OUTPUT_DIR/${cve}.csaf.json"
  done < "$ASSIGNED_FILE"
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
