# vex-tools

VEX (Vulnerability Exploitability eXchange) is a standardised way for a supplier to declare how known vulnerabilities relate to a specific product version (for example not affected, affected, fixed or under investigation). This tool generates CSAF VEX statements saying "these CVEs are fixed in our fork release", based on CVE references found in the release's commits, merged PRs and release notes.

It only emits the `fixed` status. It does not produce `not_affected`, `affected` or `under_investigation` statements.

## Requirements

- `bash` 4 or later, `git`, `jq`, `gh` (GitHub CLI) and `date` (coreutils)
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
  product-purl    PURL for the product (default: pkg:generic/<repo-name>@<release-tag>)

Options:
  --release-tag TAG     the fork release tag; the base tag is derived from it
  --since-ref REF       tag or commit to scan from (overrides base-tag derivation)
  --output-dir DIR      where to write VEX files (default: vex-output)
  --upstream-url URL    upstream repo URL for fetching the base tag
  --per-cve             also write one VEX file per CVE
```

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

Each vulnerability entry has a description note pointing at the commit, PR or release that referenced the CVE, and a `vendor_fix` remediation. The tracking ID is `nordix-<product>-vex-<date>`. The publisher is `EST` (`https://github.com/Nordix`) and the TLP label is `WHITE`.

If no CVE references are found, no VEX file is written.

## GitHub Actions

This repository is also a composite GitHub Action. It runs the `git-csaf-vex-gen-ci.sh` bundled in this repository, at the version you reference, so a repository that uses the action doesn't need its own copy of the script.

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
| `product-purl`     | | PURL for the product. |
| `repo-path`     | `.` | Folder of the repository to scan. |
| `output-dir`     | `vex-output` | Where to write the VEX files. |
| `per-cve`     | `false` | `'true'` also writes one file per CVE. |
| `github-token`     | `${{ github.token }}` | Token for `gh`. Needs `contents: read` and `pull-requests: read`. |

Outputs: `vex-file` (path to `combined.csaf.json`) and `cve-count`. Both are empty when no CVEs are found.

- Errors such as an invalid tag, an unreachable base tag or a bad token fail the step.
- Finding no CVEs does not fail it. No files are written, so check `vex-file` before using the result.

