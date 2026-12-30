<p align="center"><img src="hubtrack/static/bat.svg" alt="" width="120"></p>

# HubTrack

**Find which vulnerable library to fix first.** HubTrack imports a project, looks up its dependencies on [OSV](https://osv.dev), draws the dependency network and ranks the fixes by where each library sits in it.

![Dependency network of the sample project, with the fixing queue on the right](docs/images/network.jpg)

- **Super-hubs first.** The queue follows `k_in × k_out`, the immunization strategy from the papers below.
- **AI libraries in one filter**, by part of the stack and by year.
- **Supply chain incidents stand out.** A compromised release, such as `litellm` 1.82.8, goes to the top of the queue with its own instructions.
- **A plan you can apply**: Markdown, patched `requirements.txt` or npm overrides.
- **Runs on your computer.** Nothing in the project is executed, and only library names and versions are looked up.

[Desktop app](#desktop-app) · [Run](#run-the-executable) · [How it works](#how-it-works) · [AI and incidents](#ai-libraries-and-supply-chain-incidents) · [Import](#what-you-can-import) · [API](#api) · [CI](#terminal-and-ci) · [Metrics](#how-the-order-is-computed) · [Limits](#limits)

## Desktop app

On a Mac with Apple silicon (macOS 13+), open `hubtrack-macos-arm64.dmg` and drag HubTrack to Applications. It is the same interface in its own window, with no terminal, browser or Python needed.

The app is not notarized. If you downloaded it and macOS refuses to open it, go to System Settings, Privacy & Security, and select **Open Anyway**.

- It shares `~/.hubtrack` with the executable, so your projects appear in both. Errors go to `~/.hubtrack/desktop.log`.
- Apps opened from the Finder do not see variables set in your shell, such as `HUBTRACK_GITHUB_TOKEN`. Type the token on the page, or start it from the terminal with `/Applications/HubTrack.app/Contents/MacOS/HubTrack`.
- While it is open, the API is at port 8775 instead of 8765.

From source, on any system: `pip install -r requirements-desktop.txt && python -m hubtrack desktop`. On Linux, pywebview also needs GTK or Qt.

## Run the executable

Python is not required. Pick the file for your system:

| System | File |
|---|---|
| macOS 13+, Apple silicon | `hubtrack-macos-arm64` |
| Windows 10+ | `hubtrack-windows-x64.exe` |
| Linux x86-64 (glibc 2.28+) | `hubtrack-linux-x64` |

```bash
chmod +x hubtrack-macos-arm64
xattr -d com.apple.quarantine hubtrack-macos-arm64   # macOS: the file is not notarized
./hubtrack-macos-arm64
```

It opens http://127.0.0.1:8765 in your browser. Projects and plans live in `~/.hubtrack`. The first run unpacks a private runtime of about 140 MB into your user cache folder.

The executables are not signed with a company certificate, so macOS and Windows may warn about them. Managed computers may block them: in that case, run from source.

Select **Open the sample project** to see everything shown here.

## How it works

**1. Import.** Drop a folder, a `.zip`, a manifest, a lockfile or an SBOM, or paste the address of a GitHub or GitLab repository.

![Home page, with the drop area and the repository form](docs/images/import.jpg)

**2. Explore.** Color is severity and size is `k_in × k_out`. Select a library to see who depends on it, its vulnerabilities and the version that fixes them.

![The requests library selected, with its dependents highlighted and its vulnerabilities listed](docs/images/library.jpg)

**3. Plan.** Choose how much of the network to immunize, or add libraries one by one. HubTrack shows what is left, warns when another library blocks an upgrade and exports the result.

![Remediation plan with 16 steps, from 466 to 72 vulnerabilities](docs/images/plan.jpg)

**4. Compare.** Insights simulates how risk spreads in your project under each fixing order.

![Remaining risk as libraries are fixed, one line per strategy](docs/images/insights.jpg)

## AI libraries and supply chain incidents

**AI libraries only** keeps the AI stack in view: LLMs and agents, models and training, serving and operations, vector search and RAG. Combine it with the year to see, for example, only what was published in 2026.

![AI filter on the LiteLLM repository: 50 of 1,668 libraries, one of them vulnerable](docs/images/ai-litellm.jpg)

*The LiteLLM repository. The 50 AI libraries stay lit, and the queue shows the one that is vulnerable.*

On March 24, 2026, `litellm` 1.82.7 and 1.82.8 were published to PyPI with code that [stole credentials](https://docs.litellm.ai/blog/security-update-march-2026). The sample project pins 1.82.8 on purpose, to show how HubTrack handles a compromised release:

![Alert for litellm 1.82.8, with instructions to remove it and rotate secrets](docs/images/malware.jpg)

| Signal | When it appears |
|---|---|
| **Compromised release** | The record has a `MAL-` id or CWE-506. It comes first in any order, and the advice is to remove it and rotate the secrets |
| **Removed from PyPI** | The pinned version no longer exists there, as with `ultralytics` 8.3.41. Removal often comes before the OSV record |

Both fail the build with `--fail-on`.

The AI list is in `hubtrack/ai.py`, by category, and accepts patterns such as `langchain-*`. Anything missing from it is recognized by PyPI's AI classifier. General-purpose libraries such as numpy and pandas are left out on purpose.

## Run from source

Needs Python 3.10 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m hubtrack
```

## Build the executables

Needs Go 1.22+ and [uv](https://docs.astral.sh/uv/). Any system can build for all of them.

```bash
python packaging/build.py                 # this computer
python packaging/build.py all             # Linux, macOS (Apple silicon and Intel), Windows
python packaging/build.py app             # the desktop app, in a .dmg: only on a Mac, with Xcode's command line tools instead of Go
```

`.github/workflows/build.yml` builds each one on its own system and runs it there.

## What you can import

| Source | Transitive versions |
|---|---|
| `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `package-lock.json`, `pubspec.lock` | exact |
| CycloneDX SBOM in JSON (Maven, Gradle, Go, .NET, Rust...) | exact |
| `requirements.txt`, `pyproject.toml`, `setup.cfg` | estimated: what pip would install today |

Folders, `.zip`, loose files or a GitHub or GitLab repository. For Java:

```bash
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom   # then import target/bom.json
```

Nothing in the project is executed. The resolver uses pip's own algorithm (`resolvelib`) on PyPI metadata only, because installing a suspicious package to analyze it would run its code. Only library names and versions leave the computer, to PyPI, the npm registry and OSV. npm is only asked about libraries involved in a blocked upgrade, to find the version that unblocks it, and about those whose fix is a pre-release, to find a stable one. If there is none, the pre-release is suggested with a warning.

## GitHub and GitLab, cloud or self-hosted

On the home page choose **Cloud** for github.com and gitlab.com, or **Self-hosted** for GitHub Enterprise Server and your own GitLab. Subgroups, branches, tags and SSH clone addresses work.

Private repositories need a token with read access: *Contents* on GitHub, `read_api` on GitLab. A token typed on the page or sent to the API is used for that download and never stored. To keep one available, for example to rescan private repositories, set it in the environment:

| Server | Variables |
|---|---|
| github.com | `HUBTRACK_GITHUB_TOKEN` |
| gitlab.com | `HUBTRACK_GITLAB_TOKEN` |
| GitHub Enterprise Server | `HUBTRACK_GITHUB_ENTERPRISE_URL`, `HUBTRACK_GITHUB_ENTERPRISE_TOKEN` |
| Self-hosted GitLab | `HUBTRACK_GITLAB_SELF_HOSTED_URL`, `HUBTRACK_GITLAB_SELF_HOSTED_TOKEN` |

Each token is only sent to its own server, and only over HTTPS. If the server uses your company's certificate, it must be installed on the computer, or set `REQUESTS_CA_BUNDLE`.

## Internal packages

Looking up `acme-billing` on PyPI reveals that it exists, which helps dependency confusion attacks. List your names under **Internal packages** on the home page, in `HUBTRACK_INTERNAL="acme-*,@acme/*,com.acme:*"` or in `scan --internal`. They stay in the graph as "Not checked" and are never sent to PyPI, npm or OSV.

`HUBTRACK_PYPI_URL` replaces `https://pypi.org/pypi`. The mirror must offer PyPI's JSON API (`/{package}/json`) without a login. A mirror that only has the Simple API is not enough. `HUBTRACK_NPM_URL` does the same for `https://registry.npmjs.org`.

## API

Swagger UI is at `/docs` and the OpenAPI description at `/openapi.json`. Everything the interface does goes through `/api/v1`.

```bash
BASE=http://127.0.0.1:8765/api/v1
curl -s $BASE/projects/repository -H 'Content-Type: application/json' \
  -d '{"provider": "gitlab", "server": "https://gitlab.company.com", "repository": "team/project"}'
# {"job": "..."}  then GET /jobs/{job} until "done", then GET /projects/{id}/queue
```

![Swagger UI with the HubTrack API](docs/images/api.jpg)

### Share it with a team

```bash
export HUBTRACK_API_TOKEN="$(openssl rand -hex 32)"
hubtrack --host 0.0.0.0
```

HubTrack refuses to start on the network without this token. API clients send it as `Authorization: Bearer`, and the page asks for it. There are no separate users: everyone with the token sees every project. Put a proxy with HTTPS in front. On the network, self-hosted imports only reach the servers configured in the environment.

## How the order is computed

Edges point the way risk spreads, from a library to whoever uses it, like `DG_spread = DG.reverse` in the paper. `k_out` is how many libraries use it directly and `k_in` is how many it uses. As in the paper, every node is a library, so your project does not count as a dependent.

| Order | Metric |
|---|---|
| Super-hub (default) | `k_in × k_out`, the paper's optimal immunization |
| Bridge | betweenness, the paper's alternative when a super-hub cannot be fixed |
| Most dependents | libraries in the project that use this one, directly or not. Not from the paper |
| Severity | highest CVSS |
| Likely exploited | highest EPSS × (1 + total dependents). Not from the paper |

Two lists say how dangerous a vulnerability is in practice. Neither replaces the paper's order, which is still the default.

- [KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), from CISA: already exploited. These libraries come right after malware, in any order.
- [EPSS](https://www.first.org/epss/), from FIRST: the chance of being exploited in the next 30 days. The total counts the library itself, so one that nobody depends on is not zero. Without a score, it goes after the ones that have one.

Both are downloaded whole, at most once a day, and matched on your computer, so they never learn what your project uses. If a download fails, the last copy is used, or the scan finishes with a note. They only cover vulnerabilities with a CVE, and they do not say whether your code reaches the vulnerable part.

A compromised release (malware) always comes first, in any order. It is recognized by a `MAL-` id or by CWE-506. A pinned version that disappeared from PyPI raises its own alert and fails `--fail-on`, because removal often comes before the OSV record.

**Network protected** is the share of libraries that are neither vulnerable nor depend on one that is. A library only counts as immunized if nothing blocks its upgrade and no known vulnerability remains after it.

**Risk score** adds 10 per critical, 5 per high, 3 per medium, 1 per low and 5 per unrated vulnerability, the weights Dependency-Track uses.

### Differences from the paper

- `k_in × k_out` is zero for libraries that use no other or that no other uses, which are many of the vulnerable ones in a project. The paper does not define ties; here they go to the library with most dependents, then to the most severe.
- The paper can immunize any library. Here only vulnerable ones enter the queue, and compromised releases always come first, followed by the ones known to be exploited.
- A project's graph has almost no cycles, and there pure SIS always dies out. Here an unfixed vulnerable library is a permanent source until it is upgraded.
- Insights compares the paper's four strategies (optimal, random, combined and acquaintance) with the other orders. A fixed library leaves the network, as in the paper, or optionally just stops being a source.
- Because of these differences, the percentages in Insights are not comparable with the 80 to 90% reduction in the paper, measured on the whole Python ecosystem.

## Terminal and CI

`hubtrack` below is the executable, or `python -m hubtrack` from source.

```bash
hubtrack scan .                                # the queue, in the terminal
hubtrack scan . --ai --year 2026               # only AI libraries with a vulnerability published in 2026
hubtrack scan https://gitlab.company.com/team/app --provider gitlab
hubtrack scan . --fail-on high --json out.json # exit code 1 if anything is high or critical
```

`Jenkinsfile.example` has a ready stage. If OSV does not respond, the command exits with code 2 instead of passing the build.

## Limits

- OSV only knows what has been published. Zero vulnerabilities does not prove a project is safe.
- There are no user accounts, only one shared token. Without it, the server only accepts connections from the same computer.
- `yarn.lock` and `pnpm-lock.yaml` must become an SBOM first (`npx @cyclonedx/cdxgen -o bom.json`).
- `pubspec.lock` does not say which package requires which, so a Flutter or Dart project has no links between libraries and no blocked upgrades.
- SBOMs from dotnet-CycloneDX can look flat: `-rs` links the root to almost every package, and the internal projects that `-ipr` adds have no purl, so they are skipped.
- `HUBTRACK_OSV_URL` points to an internal OSV mirror, `HUBTRACK_KEV_URL` and `HUBTRACK_EPSS_URL` to copies of those two files, and `HUBTRACK_HOME` changes the data folder.

## Tests

```bash
pip install pytest jsonschema && python -m pytest
```

## Papers

- Mesquita, M. *Estratégias de correção de dependências de vulnerabilidades em bibliotecas*. UNIRIO.
- Dutra, M.; Mesquita, M.; Ferrari, P. *Estratégias de correção de dependências de vulnerabilidades em bibliotecas*, extended with SIR and SIS simulations. UNIRIO.
- Jia, J. B.; Shi, W.; Yang, P.; Fu, X. C. *Immunization strategies in directed networks*. Mathematical Biosciences and Engineering 17(4), 2020.
