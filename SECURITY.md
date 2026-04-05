# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 1.0.x | ✅ Yes |
| < 1.0 | ❌ No |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report privately to:

**Security 360, LLC / NEATLABS**
Email: security@neatlabs.ai

Please include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Suggested fix if you have one

We will acknowledge within 48 hours and aim to release a patch within 14 days for critical issues.

## Scope

**In scope:**
- Remote code execution via malicious repository content (e.g. crafted lockfiles)
- Credential leakage from the scan engine or metadata fetchers
- Path traversal in the directory walker
- Injection in SBOM/HTML/SARIF output that could affect consumers
- SQLite injection in scan history

**Out of scope:**
- Issues requiring physical access to the machine
- Vulnerabilities in OSV.dev, PyPI, or npm registry APIs (report to them directly)
- Social engineering attacks on maintainers

## Data Privacy

SBOMWATCH does not transmit any data except:
1. Package names and versions to **OSV.dev** for CVE lookup (Google Open Source Security)
2. Package names to **PyPI** and **npm registry** for metadata (release dates, licenses)
3. HTTP requests to **api.github.com** when scanning a GitHub URL

All scan results are stored locally in `~/.sbomwatch/sbomwatch.db`. No telemetry.
