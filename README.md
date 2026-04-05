# ⬡ SBOMWATCH

**Software Bill of Materials Generator & Vulnerability Monitor — v1.0**

> Generate a complete SBOM, check every dependency against live CVE databases, detect abandonware and license risks, and produce federal-grade attestations — all from a single Python file. Free. Open source. No API keys required for CVE data.

![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Platform: Windows/macOS/Linux](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
![Made by NEATLABS](https://img.shields.io/badge/made%20by-NEATLABS%20%C2%B7%20Security%20360%2C%20LLC-brightgreen)
![CVE Data](https://img.shields.io/badge/CVE%20data-OSV.dev-orange)
![EO 14028](https://img.shields.io/badge/EO%2014028-compliant-blue)

---

## Why This Exists

SBOM generation is now **mandatory for federal contractors** under EO 14028 and CMMC CM.L2-3.4.6. Most SBOM tools are either expensive SaaS products, require cloud accounts, or produce output that doesn't satisfy federal attestation requirements.

SBOMWATCH is a **free, open-source, offline-capable** SBOM tool that:
- Runs entirely on your machine — no cloud, no account, no telemetry
- Checks every dependency against **OSV.dev** — the same CVE database Google uses, free, no API key, updated daily
- Generates attestations in the exact language federal procurement requires
- Exports CycloneDX 1.4 and SPDX 2.3 — the two formats actually accepted by government programs

---

## Quick Start

```bash
pip install customtkinter openai==0.28
python sbomwatch.py
```

**Windows:** Double-click `LAUNCH_SBOMWATCH.bat`

**Requirements:** Python 3.9+

---

## Features

### 10 Ecosystem Parsers — with lockfile-first transitive dependency resolution

| Ecosystem | Lockfile (transitive) | Manifest (direct only) |
|---|---|---|
| 🐍 Python | `poetry.lock`, `Pipfile.lock` | `requirements*.txt`, `setup.py`, `pyproject.toml`, `setup.cfg` |
| 📦 Node.js | `package-lock.json`, `yarn.lock` | `package.json` |
| 🔵 Go | `go.sum` | `go.mod` |
| 🦀 Rust | `Cargo.lock` | `Cargo.toml` |
| 💎 Ruby | `Gemfile.lock` | `Gemfile` |
| ☕ Java | — | `pom.xml` |
| 🐘 Gradle | — | `build.gradle`, `build.gradle.kts` |
| 🔷 .NET | `packages.lock.json` | `*.csproj`, `packages.config` |
| 🐳 Docker | — | `Dockerfile` (FROM lines) |
| ⚙️ Actions | — | `.github/workflows/*.yml` |

**Lockfile-first:** When a lockfile is present alongside a manifest, SBOMWATCH uses the lockfile and suppresses the manifest. Lockfiles contain the full transitive dependency graph with exact resolved versions — critical for accurate CVE matching. Log4Shell was in a transitive dependency nobody knew they had.

### 4-Phase Analysis Pipeline

```
Phase 1 — Parse manifests & lockfiles → full transitive component graph
Phase 2 — Fetch release dates & licenses from PyPI/npm (parallel, 10 workers)
Phase 3 — Batch CVE query against OSV.dev (no API key, 100 packages/batch)
Phase 4 — Risk scoring: CVE severity + license risk + abandonware + directness
```

### Risk Scoring

Every component is scored across four signals:

| Signal | How It's Scored |
|---|---|
| CVE severity | CRITICAL / HIGH / MEDIUM / LOW per CVSS score |
| License risk | Strong copyleft (GPL/AGPL) = HIGH, Weak copyleft (LGPL/MPL) = MEDIUM |
| Abandonware | Last release >730 days = MEDIUM risk, >365 days = LOW warning |
| Transitive deps | Dev/transitive deps downgraded one severity level |

### 4 Export Formats

| Format | Use Case |
|---|---|
| **CycloneDX 1.4 JSON** | OWASP Dependency-Track, Grype, Anchore, most commercial SBOM tools |
| **SPDX 2.3 JSON** | Linux Foundation standard, federal procurement, NTIA minimum elements |
| **HTML Report** | Client delivery, leadership review, audit artifacts |
| **EO 14028 Attestation** | Federal software attestation per §4(e)(ix), CMMC CM.L2-3.4.6 mapping, signing block for DIB contractors |

### Performance
- **563 Node.js components:** Treeview renders in <1 second (vs. 9+ minutes freeze with widget-per-row approaches)
- **Metadata enrichment:** 10 parallel workers — ~10x faster than sequential
- **OSV queries:** Retry with exponential backoff on 429 rate limits (1s → 2s → 4s)

---

## Usage

### Local Repository
```
1. Launch SBOMWATCH
2. Paste path in topbar  OR  click ⊕ to browse
3. Click ▶ ANALYZE  (or press Enter)
```

### GitHub Repository (no clone needed)
```
1. Paste: https://github.com/owner/repo
2. Enter GitHub Token for private repos (optional)
3. Click ▶ ANALYZE
```

SBOMWATCH downloads the zip via GitHub API, analyzes it, and cleans up temp files automatically.

---

## UI Navigation

| Page | Description |
|---|---|
| **Scan** | Target input, credentials, analysis log, risk summary cards, CVE preview, export buttons |
| **Components** | Full SBOM table — sortable by any column, filterable by risk + ecosystem, live search. Click any row for full detail panel. |
| **Vulnerabilities** | CVE cards with CVSS scores, summaries, and OSV links for every vulnerable component |
| **Export** | CycloneDX · SPDX · HTML Report · EO 14028 Attestation |
| **History** | All previous scans stored locally — click any row to restore |
| **About** | Coverage matrix, tool info, compliance references |

---

## False Positive Design

The metadata enrichment always checks the **latest release date** of the package, not the pinned version date. A repo that pins `requests==2.18.0` won't be flagged as abandoned because requests released 2.31.0 last month. Abandonware means the *project* stopped shipping — not that *you* stopped updating your pins.

---

## Environment Variables

```bash
# Both optional — can also be entered in the UI
export GITHUB_TOKEN=ghp_...       # required only for private repos
export OPENAI_API_KEY=sk-...      # optional: enables AI threat brief
```

---

## Scan History

All results stored locally in SQLite at `~/.sbomwatch/sbomwatch.db`. Nothing leaves your machine. Load any previous scan from the History tab — findings, risk scores, and metadata are fully preserved.

---

## Tech Stack

| Component | Technology |
|---|---|
| UI | CustomTkinter (dark + light themes) |
| Treeview | ttk.Treeview with `clam` theme (handles 10,000+ rows) |
| Storage | SQLite — local only |
| CVE data | OSV.dev REST API — no key, free, daily updated |
| Metadata | PyPI JSON API + npm Registry API (parallel) |
| SBOM formats | CycloneDX 1.4, SPDX 2.3 |
| GitHub scan | GitHub REST API (zipball endpoint) |
| Dependencies | `customtkinter`, `openai==0.28` — nothing else |
| Distribution | Single `.py` file |

---

## Compliance References

- **EO 14028** §4(e)(ix) — Software Bill of Materials for federal software
- **NTIA Minimum Elements** — Name, version, supplier, dependency relationships, timestamp, SBOM author, unique identifier
- **CMMC 2.0** CM.L2-3.4.6 — Software and firmware inventory
- **NIST SP 800-218** §2.5 — Supply chain risk management
- **NIST SP 800-161r1** — Cyber Supply Chain Risk Management

---

## Changelog

### v1.0 — April 2026
- Initial release
- 10 ecosystem parsers with lockfile-first transitive resolution
- OSV.dev CVE batch lookup with retry + backoff
- 4-phase analysis pipeline
- Parallel metadata enrichment (10 workers)
- CycloneDX 1.4 + SPDX 2.3 + HTML + EO 14028 exports
- Enterprise sidebar UI with sortable Treeview (handles 500+ component repos without freezing)
- Live search + risk/ecosystem filters on components page
- Click-to-expand detail panel with full CVE list per component
- Scan history with reload
- GitHub URL scanning (no local clone required)
- Dark + light themes

---

## Roadmap

- [ ] pip-audit / npm audit integration for additional advisory sources
- [ ] SARIF export for GitHub Advanced Security upload
- [ ] Gradle lockfile support (`gradle.lockfile`)
- [ ] Maven effective POM resolution for transitive Java deps
- [ ] Scheduled monitoring mode (daily re-scan with diff alerting)
- [ ] VS Code extension wrapper
- [ ] GitHub Action — run as CI step on PRs

---

## Contributing

Pull requests welcome. Open an issue first for major changes.

When adding ecosystem parsers, please include:
1. Unit test covering the lockfile format (if applicable)
2. Unit test covering the manifest format
3. A real-world example file in `tests/fixtures/`
4. OSV ecosystem name mapping in `ECOSYSTEM_OSV`

---

## Security

Found a vulnerability in SBOMWATCH itself? See [SECURITY.md](SECURITY.md). Do not open a public issue.

---

## License

MIT License — Copyright © 2026 Security 360, LLC DBA NEATLABS

Permission granted to use, copy, modify, distribute. Attribution required — all copies must retain the NEATLABS / Security 360, LLC copyright notice.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

---

## Author

**Randy** — Founder, Security 360, LLC DBA NEATLABS
Service-Disabled Veteran-Owned Small Business (SDVOSB)
vCISO · CMMC Consultant · 28+ years federal cybersecurity

→ [neatlabs.ai](https://neatlabs.ai) · [github.com/neatlabs-ai](https://github.com/neatlabs-ai)
