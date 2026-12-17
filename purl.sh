#!/bin/bash
# shellcheck disable=SC2034  # MAPPED_DIRS, MAP_NOTE etc. are outputs read by the caller
# purl.sh — resolve product purls for git-csaf-vex-gen-ci.sh
#
# Sourced by git-csaf-vex-gen-ci.sh; not meant to be run on its own. Defines
# functions and empty registries only, so sourcing it has no side effects.
#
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
#
# Which modules are products is decided per CVE from the files its fix commits
# changed (map_commits_to_modules): each file belongs to the nearest module
# directory above it. Directories are relative to the repo root; "." is the root.
#
# Reads these globals:
#   EST_RELEASE_TAG   release tag; build files are read at this tag (HEAD if empty)
#   ECOSYSTEM         auto, maven, gradle, golang, npm, pypi, cargo or generic
#   PRODUCT_NAME      repo name, used for generic purls
#   PRODUCT_VERSION   release tag or since-ref, used for generic purls

readonly PURL_ECOSYSTEMS="auto maven gradle golang npm pypi cargo generic"

# Module directories that are never shipped products
readonly IGNORED_MODULE_RE='/(src/(test|it)|testdata|node_modules|vendor)/'
# Changed files that say nothing about which module ships a fix
readonly SKIP_FILE_RE='(^|/)(src/(test|it)|testdata|tests?|__tests__|docs?|\.github)/|_test\.go$|\.(spec|test)\.[cm]?[jt]sx?$|\.(md|adoc|rst)$'
# Build and dependency files; a change to one in an aggregator is build-wide
readonly BUILD_FILE_RE='(^|/)(pom\.xml|[^/]*\.gradle(\.kts)?|gradle\.properties|libs\.versions\.toml|go\.(mod|sum)|package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.(toml|lock)|pyproject\.toml|setup\.(cfg|py)|poetry\.lock|uv\.lock|Pipfile(\.lock)?|requirements[^/]*\.txt)$'

declare -A MODULE_DIRS=()     # module directory -> 1 (the root "." is always a module)
declare -A PURLS_FOR=()       # module directory -> its purls, newline separated
declare -A AGGREGATOR=()      # module directory -> yes/no
declare -A PRODUCT_ID_OF=()   # purl -> CSAFPID-nnnn
PRODUCT_LIST=()               # registered purls, in product ID order
REG_IDS=()                    # product IDs collected by register_dir/register_purl
MAPPED_DIRS=()                # result of map_commits_to_modules
MAP_NOTE=""                   # why map_commits_to_modules found no module

# Fails unless $1 is a supported --ecosystem value
validate_ecosystem() {
  case " $PURL_ECOSYSTEMS " in
    *" $1 "*) ;;
    *) echo "Error: unknown --ecosystem '$1' (expected maven, gradle, golang, npm, pypi, cargo or generic)" >&2; return 1 ;;
  esac
}

# Sets TREE_REF (build files are read at the release tag, not the working tree)
# and TAG_VERSION (release tag minus any path prefix and leading non-digits:
# v5.2.5-est-1 -> 5.2.5-est-1, kustomize/v1.24.0-est-2 -> 1.24.0-est-2).
purl_init() {
  TREE_REF="${EST_RELEASE_TAG:-HEAD}"
  TAG_VERSION=""
  if [ -n "$EST_RELEASE_TAG" ]; then
    TAG_VERSION="${EST_RELEASE_TAG##*/}"
    if [[ "$TAG_VERSION" =~ ^[^0-9]*([0-9].*)$ ]]; then TAG_VERSION="${BASH_REMATCH[1]}"; fi
  fi
}

# "./a/b/" -> "a/b"; "", "." and "./" -> "."
normalize_dir() {
  local p="${1#./}"
  p="${p%/}"
  echo "${p:-.}"
}

git_has()  { git cat-file -e "${TREE_REF}:$1" 2>/dev/null; }
git_file() { git show "${TREE_REF}:$1" 2>/dev/null || true; }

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

# Gradle settings (root settings.gradle[.kts]) and whether it includes subprojects
gradle_settings() { git_file settings.gradle; git_file settings.gradle.kts; }
gradle_is_multi_project() { grep -qE '^[[:space:]]*include[[:space:](]' <<< "$(gradle_settings)"; }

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

# Build system of module directory $1
eco_for_dir() {
  local dir="$1" d="" eco="$ECOSYSTEM"
  [ "$dir" = . ] || [ -z "$dir" ] || d="${dir}/"
  if [ "$eco" = auto ]; then
    eco=$(detect_ecosystem "$d")
    # Gradle subprojects are often configured entirely from the root build
    # (no build file of their own), so inherit the root's build system.
    if [ "$eco" = generic ] && [ -n "$d" ]; then eco=$(detect_ecosystem ""); fi
  fi
  echo "$eco"
}

# True if module directory $1 only groups other modules and is never shipped
# itself: a pom-packaging pom, a multi-project Gradle root, a Cargo workspace
# root or an npm workspaces root.
is_aggregator() {
  local dir="$1" d=""
  [ "$dir" = . ] || [ -z "$dir" ] || d="${dir}/"
  case "$(eco_for_dir "$dir")" in
    maven)  git_has "${d}pom.xml" && [ "$(git_file "${d}pom.xml" | pom_coords | cut -f4)" = pom ] ;;
    gradle) [ -z "$d" ] && gradle_is_multi_project ;;
    cargo)  git_has "${d}Cargo.toml" && [ -z "$(git_file "${d}Cargo.toml" | section_get package name)" ] ;;
    npm)    git_has "${d}package.json" && git_file "${d}package.json" | jq -e 'has("workspaces")' >/dev/null 2>&1 ;;
    *)      return 1 ;;
  esac
}

# Cached is_aggregator
module_is_aggregator() {
  local key="${1:-.}"
  if [ -z "${AGGREGATOR[$key]:-}" ]; then
    if is_aggregator "$key"; then AGGREGATOR[$key]=yes; else AGGREGATOR[$key]=no; fi
  fi
  [ "${AGGREGATOR[$key]}" = yes ]
}

# Prints the product purl(s) for the module in directory $1 ("." = repo root).
resolve_purls() {
  local dir="$1" d="" label eco
  [ "$dir" != . ] || dir=""
  [ -z "$dir" ] || d="${dir}/"
  label="${dir:-repo root}"

  if [ -n "$dir" ] && [ "$(git cat-file -t "${TREE_REF}:${dir}" 2>/dev/null)" != tree ]; then
    echo "Error: product directory '$dir' is not a directory at ${TREE_REF}" >&2; return 1
  fi

  eco=$(eco_for_dir "$dir")

  local group="" name="" version="" packaging="" settings="" build="" lower
  case "$eco" in
    maven)
      git_has "${d}pom.xml" || { echo "Error: no pom.xml in $label at ${TREE_REF}" >&2; return 1; }
      IFS=$'\t' read -r group name version packaging < <(git_file "${d}pom.xml" | pom_coords)
      if [ "$packaging" = pom ]; then
        echo "Error: $label pom.xml (${group}:${name}) has packaging 'pom', so it is a parent/aggregator that scanners never report." >&2
        echo "  Name a shipped module instead (e.g. hazelcast), or pass --product-purl." >&2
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
      settings=$(gradle_settings)
      if [ -z "$dir" ] && gradle_is_multi_project; then
        echo "Error: $label is a multi-project Gradle build, which scanners never report; name a subproject instead (e.g. spring-core), or pass --product-purl." >&2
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
      [ -n "$name" ] || { echo "Error: ${d}Cargo.toml has no [package] (a workspace root?); name a shipped crate instead" >&2; return 1; }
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

# ─── Product registry ──────────────────────────────────────────────────────

# Resolves and caches the purls of module directory $1 (fails on bad modules)
load_dir_purls() {
  local key purls
  key=$(normalize_dir "$1")
  [ -z "${PURLS_FOR[$key]+x}" ] || return 0
  purls=$(resolve_purls "$key") || return 1
  PURLS_FOR[$key]="$purls"
}

# Registers purl $1 as a product (once) and appends its ID to REG_IDS.
register_purl() {
  local p="$1"
  # A purl without a version matches every version, so a "fixed" claim would also
  # hide the CVE in vulnerable upstream releases.
  [[ "$p" =~ ^pkg:[a-z][a-z0-9.+-]*/[^@]+@[^@?#]+([?#].*)?$ ]] \
    || { echo "Error: product purl '$p' is not of the form pkg:<type>/<name>@<version>" >&2; return 1; }
  if [ -z "${PRODUCT_ID_OF[$p]:-}" ]; then
    PRODUCT_LIST+=("$p")
    PRODUCT_ID_OF[$p]=$(printf 'CSAFPID-%04d' "${#PRODUCT_LIST[@]}")
  fi
  REG_IDS+=("${PRODUCT_ID_OF[$p]}")
}

# Registers every purl of module directory $1 and appends their IDs to REG_IDS.
register_dir() {
  local key p
  key=$(normalize_dir "$1")
  load_dir_purls "$key" || return 1
  while IFS= read -r p; do
    [ -z "$p" ] || register_purl "$p" || return 1
  done <<< "${PURLS_FOR[$key]}"
}

# REG_IDS as a sorted, de-duplicated JSON array
ids_json() {
  printf '%s\n' ${REG_IDS[@]+"${REG_IDS[@]}"} | jq -R -s -c 'split("\n") | map(select(length > 0)) | unique'
}

# Registered products as a JSON array of {id, purl, name, version}
products_json() {
  local p
  for p in ${PRODUCT_LIST[@]+"${PRODUCT_LIST[@]}"}; do
    printf '%s\t%s\n' "${PRODUCT_ID_OF[$p]}" "$p"
  done | jq -R -s -c '
    split("\n") | map(select(length > 0) | split("\t") | {
      id: .[0],
      purl: .[1],
      name: (.[1] | sub("^pkg:[^/]+/"; "") | sub("[@?#].*$"; "") | split("/") | last),
      version: (.[1] | sub("^[^@]*@"; "") | sub("[?#].*$"; ""))
    })'
}

# ─── Fix commits -> modules ────────────────────────────────────────────────

# Indexes the module directories at TREE_REF: every directory with a build file
# (pom.xml, build.gradle[.kts], <dir>.gradle[.kts], go.mod, Cargo.toml,
# package.json, pyproject.toml, setup.cfg, setup.py) and every subproject
# included from settings.gradle[.kts]. Test, vendor and node_modules trees are
# skipped.
index_modules() {
  local f base dir inc
  MODULE_DIRS=()
  while IFS= read -r f; do
    base="${f##*/}"
    dir="."; [[ "$f" != */* ]] || dir="${f%/*}"
    case "$base" in
      pom.xml|build.gradle|build.gradle.kts|go.mod|Cargo.toml|package.json|pyproject.toml|setup.cfg|setup.py) ;;
      *.gradle|*.gradle.kts) [ "${base%%.gradle*}" = "${dir##*/}" ] || continue ;;
      *) continue ;;
    esac
    [ "$dir" != . ] || continue
    [[ "/$dir/" =~ $IGNORED_MODULE_RE ]] && continue
    MODULE_DIRS[$dir]=1
  done < <(git ls-tree -r --name-only "$TREE_REF" \
             | grep -E '(^|/)(pom\.xml|[^/]+\.gradle(\.kts)?|go\.mod|Cargo\.toml|package\.json|pyproject\.toml|setup\.(cfg|py))$' || true)

  # Gradle: include 'a', ':b:c'  ->  a, b/c
  while IFS= read -r inc; do
    inc="${inc#:}"; inc="${inc//:/\/}"
    [ -z "$inc" ] || MODULE_DIRS[$inc]=1
  done < <(gradle_settings | grep -E '^[[:space:]]*include[[:space:](]' \
             | grep -oE "['\"][^'\"]+['\"]" | tr -d "'\"" || true)
}

# Nearest module directory containing file $1 ("." if none below the root)
module_dir_for() {
  local d="."
  [[ "$1" != */* ]] || d="${1%/*}"
  while [ "$d" != . ] && [ -z "${MODULE_DIRS[$d]:-}" ]; do
    if [[ "$d" == */* ]]; then d="${d%/*}"; else d="."; fi
  done
  echo "$d"
}

# Files changed by commit $1 (for a merge: everything it brought in vs. its
# first parent, i.e. the whole pull request)
commit_files() {
  local sha="$1"
  if git rev-parse -q --verify "${sha}^2" >/dev/null; then
    git diff --name-only "${sha}^1" "$sha"
  else
    git diff-tree --no-commit-id --name-only -r --root "$sha"
  fi
}

# Maps the files changed by commits "$@" to the modules that ship them.
# Sets MAPPED_DIRS (empty if no module could be identified) and MAP_NOTE (why).
# Test, doc and CI files are ignored. A build file changed in an aggregator
# (e.g. a dependency bump in the root pom) affects every module, so it does not
# identify one.
map_commits_to_modules() {
  local sha f dir files build_wide=""
  local -A seen=()
  MAPPED_DIRS=(); MAP_NOTE=""

  files=$(for sha in "$@"; do commit_files "$sha"; done | sort -u)
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    [[ "$f" =~ $SKIP_FILE_RE ]] && continue
    dir=$(module_dir_for "$f")
    if module_is_aggregator "$dir"; then
      if [[ "$f" =~ $BUILD_FILE_RE ]]; then build_wide="${build_wide:+$build_wide, }$f"; fi
      continue
    fi
    if [ -z "${seen[$dir]:-}" ]; then seen[$dir]=1; MAPPED_DIRS+=("$dir"); fi
  done <<< "$files"

  if [ "${#MAPPED_DIRS[@]}" -eq 0 ]; then
    if [ "$#" -eq 0 ]; then MAP_NOTE="no fix commit (only mentioned in release notes)"
    elif [ -n "$build_wide" ]; then MAP_NOTE="only build-wide changes: $build_wide"
    else MAP_NOTE="fix commits change no shipped files"
    fi
  fi
}
