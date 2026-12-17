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

# ─── Parent pom changes -> child modules ───────────────────────────────────
# A dependency bump in a parent pom (e.g. <jackson.version> in the root pom)
# only reaches the child modules that use that dependency. These functions find
# the dependencies a commit changed in a parent pom and the jar modules below it
# that declare them.

declare -A POM_DIRECT=()   # pom path -> its direct <dependency> entries at TREE_REF
declare -A POM_PARENT=()   # pom path -> pom path of its Maven <parent> in this repo
POM_GRAPH_BUILT=""
PROPAGATED_DIRS=()         # result of propagate_pom_change
PROPAGATE_NOTE=""          # what propagate_pom_change found changed

# Line-based scan of the pom on stdin. Prints tab-separated records:
#   D <start> <end> <managed|direct> <groupId> <artifactId> <version> <type> <scope> <optional>
#       one per <dependency> (plugin dependencies are skipped)
#   P <line> <name> <value>
#       one per property in a <properties> block
pom_entries() {
  awk '
  function val(tag) {
    if (match($0, "<" tag ">[^<]*</" tag ">")) return substr($0, RSTART + length(tag) + 2, RLENGTH - 2 * length(tag) - 5)
    return ""
  }
  {
    gsub(/<!--.*-->/, "")
    if (incomment) { if (!index($0, "-->")) next; incomment = 0; sub(/^.*-->/, "") }
    if (index($0, "<!--")) { incomment = 1; sub(/<!--.*$/, "") }

    if ($0 ~ /<dependencyManagement>/) dm++
    if ($0 ~ /<plugin>/) plug++
    if ($0 ~ /<properties>/) props = 1
    if ($0 ~ /<\/properties>/) props = 0
    if (props && match($0, /<[A-Za-z0-9_.-]+>/)) {
      name = substr($0, RSTART + 1, RLENGTH - 2)
      if (name != "properties") print "P\t" NR "\t" name "\t" val(name)
    }
    if (!plug && $0 ~ /<dependency>/) { dep = 1; start = NR; g = a = v = t = s = o = ""; excl = 0 }
    if (dep) {
      if ($0 ~ /<exclusions>/) excl = 1
      if (!excl) {
        if ((x = val("groupId")) != "") g = x
        if ((x = val("artifactId")) != "") a = x
        if ((x = val("version")) != "") v = x
        if ((x = val("type")) != "") t = x
        if ((x = val("scope")) != "") s = x
        if ((x = val("optional")) != "") o = x
      }
      if ($0 ~ /<\/exclusions>/) excl = 0
      if ($0 ~ /<\/dependency>/) {
        print "D\t" start "\t" NR "\t" (dm ? "managed" : "direct") "\t" g "\t" a "\t" v "\t" t "\t" s "\t" o
        dep = 0
      }
    }
    if ($0 ~ /<\/plugin>/) plug--
    if ($0 ~ /<\/dependencyManagement>/) dm--
  }'
}

# Line numbers (in the new version of file $2) that commit $1 changed. For a
# merge this is everything the merge brought in relative to its first parent.
changed_lines() {
  local sha="$1" file="$2" parent
  parent=$(git rev-parse -q --verify "${sha}^1") || return 0
  git diff -U0 "$parent" "$sha" -- "$file" | awk '
    /^@@/ {
      split($3, a, ","); s = substr(a[1], 2); n = (a[2] == "") ? 1 : a[2]
      if (n == 0) print s; else for (i = 0; i < n; i++) print s + i
    }'
}

# What commit $1 changed in pom $2, as seen in that commit. Prints
#   dep <TAB> groupId <TAB> artifactId   for each changed dependency; artifactId
#                                        is "*" for a BOM import (it manages the
#                                        whole group and its subgroups)
#   prop <TAB> name                      for each changed property
# A dependency counts as changed if one of its lines changed, or its version
# uses a changed property (directly, or through up to 3 levels of properties).
changed_pom_coords() {
  local sha="$1" file="$2" entries lines
  entries=$(git show "${sha}:${file}" 2>/dev/null | pom_entries)
  lines=$(changed_lines "$sha" "$file" | tr '\n' ' ')
  [ -n "$entries" ] && [ -n "${lines// /}" ] || return 0
  LINES="$lines" awk -F'\t' '
    BEGIN { n = split(ENVIRON["LINES"], l, " "); for (i = 1; i <= n; i++) ch[l[i]] = 1 }
    { rec[NR] = $0 }
    $1 == "P" && ($2 in ch) { prop[$3] = 1 }
    $1 == "D" { for (i = $2; i <= $3; i++) if (i in ch) { hit[NR] = 1; break } }
    END {
      for (k = 0; k < 3; k++)
        for (r in rec) {
          split(rec[r], f, "\t")
          if (f[1] == "P" && !(f[3] in prop))
            for (p in prop) if (index(f[4], "${" p "}")) { prop[f[3]] = 1; break }
        }
      for (r in rec) {
        split(rec[r], f, "\t")
        if (f[1] != "D") continue
        sel = (r in hit)
        if (!sel) for (p in prop) if (index(f[7], "${" p "}")) { sel = 1; break }
        if (!sel || f[5] == "" || f[6] == "") continue
        print "dep\t" f[5] "\t" ((f[8] == "pom" && f[9] == "import") ? "*" : f[6])
      }
      for (p in prop) print "prop\t" p
    }' <<< "$entries" | sort -u
}

# Prints the <parent> groupId, artifactId and relativePath (tab separated) of
# the pom on stdin; empty fields if it has no parent.
pom_parent() {
  awk '
    /<parent>/ { p = 1 }
    p {
      if (match($0, /<groupId>[^<]*/)) g = substr($0, RSTART + 9, RLENGTH - 9)
      if (match($0, /<artifactId>[^<]*/)) a = substr($0, RSTART + 12, RLENGTH - 12)
      if (match($0, /<relativePath>[^<]*/)) r = substr($0, RSTART + 14, RLENGTH - 14)
      if (match($0, /<relativePath *\/>/)) r = "-"
    }
    /<\/parent>/ { exit }
    END { printf "%s\t%s\t%s\n", g, a, r }'
}

# Builds POM_PARENT: for every module pom, the pom of its Maven <parent>, found
# by groupId:artifactId among the repo's poms, else by <relativePath> (default
# ../pom.xml). Parents outside the repo (e.g. org.apache:apache) are left out.
# Inheritance follows <parent>, not directories: Camel's modules inherit from
# parent/pom.xml, a sibling directory.
build_pom_graph() {
  [ -z "$POM_GRAPH_BUILT" ] || return 0
  POM_GRAPH_BUILT=1
  local m pom dir g a v pk pg pa rp target
  local -A by_coords=() parent_of=()
  for m in . "${!MODULE_DIRS[@]}"; do
    pom="pom.xml"; [ "$m" = . ] || pom="$m/pom.xml"
    git_has "$pom" || continue
    IFS=$'\t' read -r g a v pk < <(git_file "$pom" | pom_coords)
    [ -z "$g" ] || [ -z "$a" ] || by_coords["$g:$a"]="$pom"
    parent_of[$pom]=$(git_file "$pom" | pom_parent)
  done
  for pom in "${!parent_of[@]}"; do
    IFS=$'\t' read -r pg pa rp <<< "${parent_of[$pom]}"
    [ -n "$pa" ] || continue
    target="${by_coords["$pg:$pa"]:-}"
    if [ -z "$target" ] && [ "$rp" != "-" ]; then
      dir="."; [[ "$pom" != */* ]] || dir="${pom%/*}"
      rp="${rp:-../pom.xml}"; [[ "$rp" == *.xml ]] || rp="${rp%/}/pom.xml"
      target=$(realpath -m --relative-to=/r "/r/$dir/$rp" 2>/dev/null || true)
      git_has "$target" || target=""
    fi
    [ -z "$target" ] || [ "$target" = "$pom" ] || POM_PARENT[$pom]="$target"
  done
}

# Prints pom $1 and its Maven parent poms in this repo, nearest first
pom_chain() {
  local pom="$1" i=0
  while [ -n "$pom" ] && [ "$i" -lt 20 ]; do
    echo "$pom"
    pom="${POM_PARENT[$pom]:-}"; i=$((i + 1))
  done
}

# Caches the direct <dependency> entries of pom $1 at TREE_REF in POM_DIRECT
load_pom_direct() {
  [ -z "${POM_DIRECT[$1]+x}" ] || return 0
  POM_DIRECT[$1]=$(git_file "$1" | pom_entries | awk -F'\t' '$1 == "D" && $4 == "direct"')
}

# True if the dependency entries on stdin use one of the coordinates in $1
# (changed_pom_coords output): a matching dependency without its own version
# (so the parent's managed version applies), or any dependency whose version
# uses a changed property. Test-scoped dependencies don't ship, so they don't
# count.
deps_use_coords() {
  COORDS="$1" awk -F'\t' '
    BEGIN {
      n = split(ENVIRON["COORDS"], L, "\n")
      for (i = 1; i <= n; i++) {
        split(L[i], c, "\t")
        if (c[1] == "prop") prop[c[2]] = 1
        else if (c[1] == "dep") { grp[++m] = c[2]; art[m] = c[3] }
      }
    }
    $1 == "D" && $9 != "test" {
      for (p in prop) if (index($7, "${" p "}")) { used = 1; exit }
      if ($7 != "") next
      for (i = 1; i <= m; i++)
        if ((art[i] == "*" && ($5 == grp[i] || index($5, grp[i] ".") == 1)) \
            || ($5 == grp[i] && $6 == art[i])) { used = 1; exit }
    }
    END { exit !used }'
}

# Propagates commit $1's change to parent pom $2 to the jar modules that
# inherit from it (through <parent>) and use what changed. Dependencies a
# module inherits from the <dependencies> of its parent poms count as its own.
# Sets PROPAGATED_DIRS and PROPAGATE_NOTE; fails if nothing could be propagated
# (e.g. a plugin or build config change, or a BOM pom no module inherits from).
propagate_pom_change() {
  local sha="$1" file="$2" coords m chain pom deps
  PROPAGATED_DIRS=(); PROPAGATE_NOTE=""
  coords=$(changed_pom_coords "$sha" "$file")
  if [ -z "$coords" ]; then PROPAGATE_NOTE="no dependency or property change"; return 1; fi
  PROPAGATE_NOTE=$(awk -F'\t' '$1 == "dep" { printf "%s%s:%s", sep, $2, $3; sep = ", " }' <<< "$coords")
  [ -n "$PROPAGATE_NOTE" ] \
    || PROPAGATE_NOTE=$(awk -F'\t' '$1 == "prop" { printf "%s${%s}", sep, $2; sep = ", " }' <<< "$coords")
  build_pom_graph

  for m in "${!MODULE_DIRS[@]}"; do
    git_has "$m/pom.xml" || continue
    module_is_aggregator "$m" && continue
    chain=$(pom_chain "$m/pom.xml")
    grep -qxF "$file" <<< "$chain" || continue
    deps=""
    while IFS= read -r pom; do
      load_pom_direct "$pom"; deps+="${POM_DIRECT[$pom]}"$'\n'
    done <<< "$chain"
    if deps_use_coords "$coords" <<< "$deps"; then PROPAGATED_DIRS+=("$m"); fi
  done

  if [ "${#PROPAGATED_DIRS[@]}" -eq 0 ]; then PROPAGATE_NOTE="$PROPAGATE_NOTE, used by no module"; return 1; fi
  mapfile -t PROPAGATED_DIRS < <(printf '%s\n' "${PROPAGATED_DIRS[@]}" | sort)
  fork_dep_purls "$file" "$coords"
}

# ─── Fork dependency purls ─────────────────────────────────────────────────
# When a parent pom bump moves a dependency to a fork build (e.g. Spring
# 5.3.39-est-2), scanners report that dependency as a package of its own,
# reached through in-repo and third-party modules alike. Naming the dependency
# itself as a fixed product covers every path to it. Only fork versions count:
# an upstream release (e.g. Jackson 2.23.0) is already known to scanners as
# fixed, so a VEX entry adds nothing.

readonly FORK_VERSION_RE='-est-[0-9]+'
PROPAGATED_PURLS=()   # set by propagate_pom_change via fork_dep_purls

# Version of dependency $2:$3 as managed or declared in pom $1 at TREE_REF,
# with ${...} resolved from the pom's own properties (up to 5 levels) and
# ${project.version}. Prints nothing if absent or unresolved.
pom_dep_version() {
  local file="$1" g="$2" a="$3" own_version
  own_version=$(git_file "$file" | pom_coords | cut -f3)
  git_file "$file" | pom_entries | G="$g" A="$a" PV="$own_version" awk -F'\t' '
    $1 == "P" { prop[$3] = $4 }
    $1 == "D" && $5 == ENVIRON["G"] && $6 == ENVIRON["A"] && $7 != "" && v == "" { v = $7 }
    END {
      prop["project.version"] = ENVIRON["PV"]; prop["pom.version"] = ENVIRON["PV"]
      for (i = 0; i < 5 && match(v, /\$\{[^}]+\}/); i++) {
        k = substr(v, RSTART + 2, RLENGTH - 3)
        if (!(k in prop) || prop[k] == "") exit
        v = substr(v, 1, RSTART - 1) prop[k] substr(v, RSTART + RLENGTH)
      }
      if (v != "" && v !~ /\$\{/) print v
    }'
}

# Sets PROPAGATED_PURLS to the purls of the dependencies in $2
# (changed_pom_coords output for pom $1) whose version at the release tag is a
# fork build. BOM imports ("*") are skipped: the artifacts they manage aren't
# listed in the pom.
fork_dep_purls() {
  local file="$1" coords="$2" kind g a v
  PROPAGATED_PURLS=()
  while IFS=$'\t' read -r kind g a; do
    [ "$kind" = dep ] && [ "$a" != "*" ] || continue
    v=$(pom_dep_version "$file" "$g" "$a")
    [[ "$v" =~ $FORK_VERSION_RE ]] || continue
    PROPAGATED_PURLS+=("pkg:maven/${g}/${a}@${v}")
  done <<< "$coords"
}

# ─── In-repo module dependencies ───────────────────────────────────────────
# A jar module with no code of its own (no src/main) only re-exports the modules
# it depends on. Camel's camel-core, for example, is an empty jar that pulls in
# camel-support, camel-base and the core components, and it is the artifact
# advisories name. A fix in camel-support therefore also ships in camel-core.
# A module with its own code is not added: the fixed module is still reported
# as a package of its own, so the VEX entry for it covers that module's users.

# Module directories that are test suites, never shipped (tests/, it/,
# *-test(s), *-it, *-itest(s))
readonly TEST_MODULE_RE='(^|/)([^/]*-)?(tests?|its?|itests?)(/|$)'

declare -A MAVEN_DEPENDENTS=()   # pom path -> poms that depend on it (compile/runtime), newline separated
MAVEN_DEPS_BUILT=""
ADDED_DIRS=()                    # result of add_reexporting_modules
ADDED_NOTE=""

# True if module directory $1 has no main sources or resources of its own
module_has_no_code() {
  [ -z "$(git ls-tree --name-only "${TREE_REF}:$1/src/main" 2>/dev/null)" ]
}

# Builds MAVEN_DEPENDENTS from the direct compile/runtime <dependency> entries
# of every module pom (test, provided and optional dependencies don't ship).
build_maven_dependents() {
  [ -z "$MAVEN_DEPS_BUILT" ] || return 0
  MAVEN_DEPS_BUILT=1
  local m pom g a v pk dg da target
  local -A by_coords=()
  for m in "${!MODULE_DIRS[@]}"; do
    pom="$m/pom.xml"
    git_has "$pom" || continue
    IFS=$'\t' read -r g a v pk < <(git_file "$pom" | pom_coords)
    [ -z "$g" ] || [ -z "$a" ] || by_coords["$g:$a"]="$pom"
  done
  for m in "${!MODULE_DIRS[@]}"; do
    pom="$m/pom.xml"
    git_has "$pom" || continue
    load_pom_direct "$pom"
    while IFS=$'\t' read -r dg da; do
      target="${by_coords["$dg:$da"]:-}"
      [ -n "$target" ] && [ "$target" != "$pom" ] || continue
      MAVEN_DEPENDENTS[$target]+="$pom"$'\n'
    done < <(awk -F'\t' '$1 == "D" && ($9 == "" || $9 == "compile" || $9 == "runtime") && $10 != "true" { print $5 "\t" $6 }' \
               <<< "${POM_DIRECT[$pom]}")
  done
}

# Adds to MAPPED_DIRS every jar module with no code of its own whose in-repo
# compile/runtime dependencies include a mapped module, directly or through
# other modules (camel-core -> camel-core-engine -> camel-support). Only the
# empty modules are added; modules with code along the way are only walked
# through. Test modules (by path: tests/, *-test, *-it, ...) are skipped, as
# they look the same (no src/main) but are never shipped. Sets ADDED_DIRS and
# ADDED_NOTE. Maven only; other build systems are left as they are.
add_reexporting_modules() {
  local dir dep d queue=()
  local -A seen=()
  ADDED_DIRS=(); ADDED_NOTE=""
  for dir in "${MAPPED_DIRS[@]}"; do seen[$dir]=1; git_has "$dir/pom.xml" && queue+=("$dir"); done
  [ "${#queue[@]}" -gt 0 ] || return 0
  build_maven_dependents

  while [ "${#queue[@]}" -gt 0 ]; do
    dir="${queue[0]}"; queue=("${queue[@]:1}")
    while IFS= read -r dep; do
      [ -n "$dep" ] || continue
      d="${dep%/pom.xml}"
      [ -z "${seen[$d]:-}" ] || continue
      seen[$d]=1
      queue+=("$d")
      [[ "$d" =~ $TEST_MODULE_RE ]] && continue
      module_is_aggregator "$d" && continue
      module_has_no_code "$d" || continue
      ADDED_DIRS+=("$d"); MAPPED_DIRS+=("$d")
    done <<< "${MAVEN_DEPENDENTS[$dir/pom.xml]:-}"
  done
  [ "${#ADDED_DIRS[@]}" -eq 0 ] || ADDED_NOTE="re-exported by ${ADDED_DIRS[*]}"
}

# ─── Mapping ───────────────────────────────────────────────────────────────

# Maps the files changed by commits "$@" to the modules that ship them.
# Sets MAPPED_DIRS (empty if no module could be identified), DEP_PURLS (fork
# dependency builds a parent pom bump moved to, see fork_dep_purls) and
# MAP_NOTE (how, or why not). Test, doc and CI files are ignored. A pom change in an
# aggregator is propagated to the child modules that use the changed
# dependency; other build-wide changes don't identify a module. Jar modules
# with no code of their own that depend on a mapped module are added too.
map_commits_to_modules() {
  local sha f dir files p build_wide="" via=""
  local -A seen=() noted=() seen_purl=()
  MAPPED_DIRS=(); DEP_PURLS=(); MAP_NOTE=""

  for sha in "$@"; do
    files=$(commit_files "$sha")
    while IFS= read -r f; do
      [ -n "$f" ] || continue
      [[ "$f" =~ $SKIP_FILE_RE ]] && continue
      dir=$(module_dir_for "$f")
      if module_is_aggregator "$dir"; then
        [[ "$f" =~ $BUILD_FILE_RE ]] || continue
        if [[ "$f" == pom.xml || "$f" == */pom.xml ]] && propagate_pom_change "$sha" "$f"; then
          [ -n "${noted[$f]:-}" ] || via="${via:+$via; }propagated from $f ($PROPAGATE_NOTE)"
          noted[$f]=1
          for dir in "${PROPAGATED_DIRS[@]}"; do
            if [ -z "${seen[$dir]:-}" ]; then seen[$dir]=1; MAPPED_DIRS+=("$dir"); fi
          done
          for p in ${PROPAGATED_PURLS[@]+"${PROPAGATED_PURLS[@]}"}; do
            if [ -z "${seen_purl[$p]:-}" ]; then seen_purl[$p]=1; DEP_PURLS+=("$p"); fi
          done
        else
          if [ -n "$PROPAGATE_NOTE" ] && [[ "$f" == *pom.xml ]]; then
            [[ "$build_wide" == *"$f ("* ]] || build_wide="${build_wide:+$build_wide, }$f ($PROPAGATE_NOTE)"
          elif [[ "$build_wide" != *"$f"* ]]; then
            build_wide="${build_wide:+$build_wide, }$f"
          fi
        fi
        continue
      fi
      if [ -z "${seen[$dir]:-}" ]; then seen[$dir]=1; MAPPED_DIRS+=("$dir"); fi
    done <<< "$files"
  done

  if [ "${#MAPPED_DIRS[@]}" -gt 0 ]; then
    add_reexporting_modules
    MAP_NOTE="$via"
    [ -z "$ADDED_NOTE" ] || MAP_NOTE="${MAP_NOTE:+$MAP_NOTE; }$ADDED_NOTE"
  elif [ "$#" -eq 0 ]; then MAP_NOTE="no fix commit (only mentioned in release notes)"
  elif [ -n "$build_wide" ]; then MAP_NOTE="only build-wide changes: $build_wide"
  else MAP_NOTE="fix commits change no shipped files"
  fi
}
