# vex-tools

VEX (Vulnerability Exploitability eXchange) is a standardised way for a supplier to declare how known vulnerabilities relate to a specific product version (for example not affected, affected, fixed or under investigation). This tool generates CSAF VEX statements saying "these CVEs are fixed in our fork release", based on CVE references found in the release's commits, merged PRs and release notes.

It only emits the `fixed` status. It does not produce `not_affected`, `affected` or `under_investigation` statements.

## Requirements

- `bash` 4 or later, `git`, `jq`, `gh` (GitHub CLI), `awk`, `sed` and `date` (coreutils)
- `gh` authenticated: set `GH_TOKEN`, or run `gh auth login`

## Prerequisites

For the VEX to be complete and accurate:

- The repository is hosted on GitHub (`origin` is a github.com URL). It must be a fork if you want the upstream repo auto-detected; otherwise pass `--upstream-url`, or have the base tag already in the clone.
- Release tags follow `<upstream tag>-est-<number>`, for example `v1.7.3-est-1` or `camel-3.14.10-est-1`. The script strips the `-est` suffix to get the upstream base tag.
- The upstream base tag exists, either in the local clone or in the upstream repo. If it cannot be found, the script exits with an error.
- Each fix names its CVE (`CVE-YYYY-` followed by four or more digits) in at least one of: a commit message (subject or body), a merged pull request title or description, or the release notes. A fix that is not named anywhere is not detected.

## Usage

Run it against a clone of the fork, with all history and tags. The scan stops at the release tag, so it doesn't matter which commit is checked out:

```bash
# VEX for a specific release
./git-csaf-vex-gen-ci.sh . --release-tag camel-3.14.10-est-1

# Latest <upstream tag>-est-<number> tag in the repo (auto-detected), one file per CVE
./git-csaf-vex-gen-ci.sh . --per-cve

# Upstream repo cannot be detected from GitHub: give it explicitly
./git-csaf-vex-gen-ci.sh . --release-tag v5.3.39-est-1 \
  --upstream-url https://github.com/spring-projects/spring-framework.git
```

```
Usage: ./git-csaf-vex-gen-ci.sh [repo-path] [product-purl] [OPTIONS]
  repo-path       path to the git repo (default: .)
  product-purl    PURL for the product (same as --product-purl)

Product options (default: per CVE, the modules its fix commits changed):
  --fallback-path DIR   module for CVEs whose fix commits don't identify one; repeatable
  --product-path DIR    shipped module for every CVE (overrides detection); repeatable
  --product-purl PURL   explicit product purl for every CVE (overrides detection); repeatable
  --ecosystem NAME      maven, gradle, golang, npm, pypi, cargo or generic (default: auto-detect)

Options:
  --release-tag TAG     the fork release tag; the base tag is derived from it
  --since-ref REF       tag or commit to scan from (overrides base-tag derivation)
  --output-dir DIR      where to write VEX files (default: vex-output)
  --upstream-url URL    upstream repo URL for fetching the base tag
  --per-cve             also write one VEX file per CVE
```

## Product purls

A scanner only applies a VEX statement when the product purl in it matches the purl the scanner reports for the package it found: same type, namespace, name and version. Grype compares the whole purl string. If they differ, the statement is silently ignored and the CVE stays reported. So the purl has to be the one the artifact is published under, not the git repo name.

The script reads it from the build files at the release tag (the logic is in `purl.sh`):

| Build file | Purl |
|---|---|
| `pom.xml` | `pkg:maven/<groupId>/<artifactId>@<version>` |
| `build.gradle[.kts]`, `settings.gradle[.kts]` | `pkg:maven/<group>/<project name>@<version>` |
| `go.mod` | `pkg:golang/<module path>@v<tag version>` |
| `package.json` | `pkg:npm/<name>@<version>` |
| `pyproject.toml`, `setup.cfg`, `setup.py` | `pkg:pypi/<normalised name>@<version>` |
| `Cargo.toml` | `pkg:cargo/<name>@<version>` |
| none of the above | `pkg:generic/<repo name>@<release tag>`, with a warning. Scanners rarely report generic purls, so pass `--product-purl`. |

- The version comes from the build file. If it is missing, a `-SNAPSHOT`, or dynamic (`${...}`, `attr:`), the release tag version is used instead (`v5.3.39-est-1` gives `5.3.39-est-1`). Go module versions always come from the tag.
- Go module paths are emitted as written, plus a lowercased copy if they differ (Trivy lowercases, Grype does not).
- Use `--product-purl` for anything detection gets wrong, such as shaded or renamed artifacts, container images (`pkg:oci/...`), or builds the script can't read.

### Which modules each CVE is fixed in

Multi-module repos ship several artifacts, and a fix usually lands in only some of them. So, by default, each CVE is marked `fixed` only in the modules its fix commits changed:

1. Every commit that names the CVE is collected: matching commit messages, and the merge commit of matching PRs (a merge counts as the whole PR).
2. Each changed file is mapped to the nearest directory above it with a build file (`pom.xml`, `build.gradle[.kts]`, `<dir>.gradle`, `go.mod`, `Cargo.toml`, `package.json`, `pyproject.toml`, `setup.cfg`/`setup.py`, or a Gradle `include`).
3. Test, doc and CI files (`src/test/`, `testdata/`, `docs/`, `.github/`, `*_test.go`, `*.md`, ...) are ignored.
4. Files in an aggregator are skipped. An aggregator is a root `pom.xml` with `<packaging>pom</packaging>`, a multi-project Gradle root, a Cargo workspace root or an npm workspaces root; scanners never report these.
5. A change to a parent `pom.xml` is passed down to the child modules that use it:
   - The script finds the dependencies the commit changed: edited `<dependency>` entries, and entries whose `<version>` uses a changed property. It follows `${...}` chains, and a changed BOM import (`<type>pom</type>`, `<scope>import</scope>`) covers its whole groupId and subgroups.
   - Inheritance follows each pom's `<parent>` (matched by groupId:artifactId among the repo's poms, else `<relativePath>`), not the directory layout. Camel's modules, for example, inherit from `parent/pom.xml`, a sibling directory.
   - A module that inherits from the changed pom gets the CVE if it, or a pom in its parent chain, declares one of those dependencies without pinning its own version, or with a version that uses a changed property. Test-scoped dependencies don't count.

   For example, Hazelcast's Jackson bump changes `<jackson.version>`, which versions the `jackson-bom` import. So the CVEs go to the 11 jar modules that ship a `com.fasterxml.jackson.*` dependency, and not to the other 20 or so.

6. Maven jar modules with no code of their own (no `src/main`) that depend on a mapped module are added too. They only re-export other modules, and they are often the artifact an advisory names. Camel's `camel-core`, for example, is an empty jar that pulls in `camel-support` and `camel-base` through `camel-core-engine`, so a fix in `camel-support` is also marked fixed in `camel-core`. In-repo compile and runtime dependencies are followed through any number of modules, but only the empty ones are added. Test modules (paths like `tests/`, `*-test`, `*-it`) are skipped.

Modules with their own code that depend on a fixed module are not added: the fixed module is still reported as a separate package, so its VEX entry covers them.

7. When a parent pom bump moves a dependency to a fork build (a version containing `-est-<number>`, e.g. Spring `5.3.39-est-2`), the dependency itself is added as a fixed product: `pkg:maven/org.springframework/spring-core@5.3.39-est-2`. Scanners report it as its own package wherever it sits in the tree, including under third-party libraries such as `spring-batch-core`, so this covers every path to it. Bumps to upstream releases (e.g. Jackson `2.23.0`) are not added: scanners already know those versions are fixed.

   This says the fork build is fixed everywhere, not only inside this project. It relies on the commit that names the CVE being the one that moved to that build. BOM imports are skipped, because the artifacts they manage aren't listed in the pom.

For library bumps, only direct dependencies declared in the poms are considered when choosing modules. A module that gets the library transitively through a third-party dependency is not marked; for example, Camel's `camel-spring-batch` gets Spring through `spring-batch-core`. Plugin and build-config changes, and poms no module inherits from (such as a published BOM), are not propagated.

A CVE ends up with no module when its fix only touches build-wide files that can't be propagated (for example a plugin version, a Gradle file, or a dependency no module declares), or when it is only named in release notes. Those CVEs get the `--fallback-path` modules, or the repo root if the root is itself a shipped module (a single-module project). Otherwise the run fails and lists the CVEs, rather than guess.

`--product-path` and `--product-purl` turn detection off: every CVE is marked fixed in exactly those products.

```bash
# Maven multi-module. Code fixes map to their modules; the Jackson bump in the
# parent pom is propagated to the modules that use Jackson.
./git-csaf-vex-gen-ci.sh . --release-tag v5.2.5-est-1

# Gradle multi-project: each backport maps to the spring-* modules it changed
./git-csaf-vex-gen-ci.sh . --release-tag v5.3.39-est-1

# Go: single module at the root, so every CVE maps to it
./git-csaf-vex-gen-ci.sh . --release-tag v1.7.3-est-1

# Same products for every CVE, no detection
./git-csaf-vex-gen-ci.sh . --release-tag v5.2.5-est-1 \
  --product-path hazelcast --product-path hazelcast-spring
```

The run prints `CVE -> product IDs (reason)` for every CVE. Check it before publishing.

Check the result before publishing. Scan something that depends on the release with and without the VEX, and confirm the CVEs move to suppressed:

```bash
trivy fs . --vex combined.csaf.json --show-suppressed
grype dir:. --vex combined.csaf.json --by-cve
```

Grype needs `--by-cve`. Without it Grype reports many findings under their GHSA ID, and its CSAF support only matches a VEX statement on the CVE ID, so nothing is suppressed. CSAF only allows CVE IDs, so this can't be fixed in the VEX.

The run prints each CVE it finds together with where it came from (a commit, a PR number or a release tag), and a total. Compare that against what you expect for the release before publishing the VEX.

## Release tags

Release tags are expected to look like `<upstream tag>-est-<number>`, for example `v1.7.3-est-1` or `camel-3.14.10-est-2`. The script strips the `-est` suffix to get the upstream base tag (`camel-3.14.10-est-2` becomes `camel-3.14.10`). If the base tag is not in the local clone, it is fetched from the upstream repo (taken from the GitHub fork parent, or from `--upstream-url`).

If `--release-tag` and `--since-ref` are both omitted, the script uses the most recent release tag in the repo.

## How it works

The scan window runs from the upstream base tag (inclusive) to the release. CVE IDs are collected from three places, in this order:

1. **Commit messages** (subject and body).
2. **Merged pull requests**: title and description, for PRs whose merge commit is inside the scanned window.
3. **GitHub release notes** for tags inside the window.

A CVE is recorded once, by the first source that mentions it. This matters for PRs: a PR title can name CVEs that its commit message does not.

## Output

Files are written to the output directory (default `vex-output/`):

- `combined.csaf.json`: one CSAF 2.0 VEX document listing every CVE as `fixed` in the release
- `CVE-YYYY-NNNN.csaf.json`: one document per CVE (only with `--per-cve`)

The product tree has one product per purl (`CSAFPID-0001`, `CSAFPID-0002`, ...). Each vulnerability entry lists the products it is fixed in (see above), and has a description note pointing at the commit, PR or release that referenced the CVE, and a `vendor_fix` remediation. The tracking ID is `nordix-<product>-vex-<date>`. The publisher is `EST` (`https://github.com/Nordix`) and the TLP label is `WHITE`.

If no CVE references are found, no VEX file is written.

## GitHub Actions

This repository is also a composite GitHub Action. It runs the `git-csaf-vex-gen-ci.sh` bundled in this repository, at the version you reference, so a repository that uses the action doesn't need its own copy of the script.

The script sources `purl.sh` (the product purl resolution) from its own directory. If you copy the script somewhere else, copy `purl.sh` with it.

  ```yaml
  permissions:
    contents: read
  
  jobs:
    vex:
      runs-on: ubuntu-latest
      steps:
        - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
          with:
            fetch-depth: 0     # full history and tags are required
  
        - name: Generate CSAF VEX
          id: vex
          uses: Nordix/vex-tools@5feece152b0ba265887f7ad2bdb600613be83370
          with:
            # relies on a "Determine release tag" step (id: tag) and on the upstream_url
            # input, both defined elsewhere in the workflow
            release-tag: ${{ steps.tag.outputs.release_tag }}
            upstream-url: ${{ github.event.inputs.upstream_url }}
            per-cve: 'true'
  ```

Pin to a release tag, or to a full commit SHA for the strictest pinning. Avoid `@main`.

| Input | Default | Description |
|---|---|---|
| `release-tag`     | latest `-est-<number>` tag | Fork release tag. Also the upper bound of the scan. |
| `since-ref`     | | Tag or commit to scan from. Overrides the derived base tag. |
| `upstream-url`     | | Upstream repo URL for fetching the base tag. |
| `product-purl`     | | Product purl(s), whitespace separated. Skips detection. |
| `fallback-path`     | | Modules for CVEs whose fix commits don't identify one, whitespace separated (e.g. `hazelcast`). |
| `product-path`     | | Shipped module directories for every CVE, whitespace separated. Overrides detection. |
| `ecosystem`     | auto-detect | `maven`, `gradle`, `golang`, `npm`, `pypi`, `cargo` or `generic`. |
| `repo-path`     | `.` | Folder of the repository to scan. |
| `output-dir`     | `vex-output` | Where to write the VEX files. |
| `per-cve`     | `false` | `'true'` also writes one file per CVE. |
| `github-token`     | `${{ github.token }}` | Token for `gh`. Needs `contents: read` and `pull-requests: read`. |

Outputs: `vex-file` (path to `combined.csaf.json`) and `cve-count`. Both are empty when no CVEs are found.

- Errors such as an invalid tag, an unreachable base tag or a bad token fail the step.
- Finding no CVEs does not fail it. No files are written, so check `vex-file` before using the result.

