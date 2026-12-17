#!/bin/bash
# purl.sh — resolve product purls for git-csaf-vex-gen-ci.sh
#
# Sourced by git-csaf-vex-gen-ci.sh; not meant to be run on its own. Defines
# functions only, so sourcing it has no side effects.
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
# Entry point: resolve_products. It must run inside the target repository and
# reads these globals:
#   EST_RELEASE_TAG   release tag; build files are read at this tag (HEAD if empty)
#   ECOSYSTEM         auto, maven, gradle, golang, npm, pypi, cargo or generic
#   PRODUCT_PATHS     array of module directories to resolve
#   PRODUCT_PURLS     array of explicit purls (kept as given)
#   PRODUCT_NAME      repo name, used for generic purls
#   PRODUCT_VERSION   release tag or since-ref, used for generic purls
# and sets:
#   PRODUCTS_JSON     JSON array of {id, name, version, purl}
#   PRODUCT_IDS_JSON  JSON array of the product IDs

readonly PURL_ECOSYSTEMS="auto maven gradle golang npm pypi cargo generic"

# Fails unless $1 is a supported --ecosystem value
validate_ecosystem() {
  case " $PURL_ECOSYSTEMS " in
    *" $1 "*) ;;
    *) echo "Error: unknown --ecosystem '$1' (expected maven, gradle, golang, npm, pypi, cargo or generic)" >&2; return 1 ;;
  esac
}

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

# Resolves PRODUCT_PATHS (default: the repo root) into purls, appends them to
# PRODUCT_PURLS, and sets PRODUCTS_JSON and PRODUCT_IDS_JSON.
resolve_products() {
  local path resolved p

  # Build files are read at the release tag, not from the working tree
  TREE_REF="${EST_RELEASE_TAG:-HEAD}"

  # Version taken from the release tag: path prefix and leading non-digits removed
  # (v5.2.5-est-1 -> 5.2.5-est-1, camel-3.14.10-est-1 -> 3.14.10-est-1,
  #  kustomize/v1.24.0-est-2 -> 1.24.0-est-2)
  TAG_VERSION=""
  if [ -n "$EST_RELEASE_TAG" ]; then
    TAG_VERSION="${EST_RELEASE_TAG##*/}"
    if [[ "$TAG_VERSION" =~ ^[^0-9]*([0-9].*)$ ]]; then TAG_VERSION="${BASH_REMATCH[1]}"; fi
  fi

  if [ "${#PRODUCT_PURLS[@]}" -eq 0 ] && [ "${#PRODUCT_PATHS[@]}" -eq 0 ]; then
    PRODUCT_PATHS=("")
  fi
  for path in ${PRODUCT_PATHS[@]+"${PRODUCT_PATHS[@]}"}; do
    path="${path#./}"; path="${path%/}"; [ "$path" != . ] || path=""
    resolved=$(resolve_purls "$path") || return 1
    while IFS= read -r p; do PRODUCT_PURLS+=("$p"); done <<< "$resolved"
  done

  # A purl without a version matches every version, so a "fixed" claim would also
  # hide the CVE in vulnerable upstream releases.
  for p in "${PRODUCT_PURLS[@]}"; do
    [[ "$p" =~ ^pkg:[a-z][a-z0-9.+-]*/[^@]+@[^@?#]+([?#].*)?$ ]] \
      || { echo "Error: product purl '$p' is not of the form pkg:<type>/<name>@<version>" >&2; return 1; }
  done

  # Products as a JSON array of {id, name, version, purl}; de-duplicated, IDs in order
  PRODUCTS_JSON=$(printf '%s\n' "${PRODUCT_PURLS[@]}" | awk '!seen[$0]++' | jq -R -s -c '
    split("\n") | map(select(length > 0)) | to_entries | map({
      id: ("CSAFPID-" + ((.key + 1) | tostring | ("000" + .)[-4:])),
      purl: .value,
      name: (.value | sub("^pkg:[^/]+/"; "") | sub("[@?#].*$"; "") | split("/") | last),
      version: (.value | sub("^[^@]*@"; "") | sub("[?#].*$"; ""))
    })')
  # shellcheck disable=SC2034  # output, read by the caller
  PRODUCT_IDS_JSON=$(jq -c 'map(.id)' <<< "$PRODUCTS_JSON")
}
