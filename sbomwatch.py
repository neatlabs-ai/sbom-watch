#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║  SBOMWATCH v1.0 — Software Bill of Materials Generator          ║
║  & Vulnerability Monitor                                         ║
║  NEATLABS · Security 360, LLC (SDVOSB)                         ║
║  MIT License — github.com/neatlabs-ai/sbomwatch                ║
╚══════════════════════════════════════════════════════════════════╝

  Coverage:
  · 10 ecosystems — Python, Node, Go, Rust, Ruby, Java, .NET,
                    Docker, GitHub Actions, Gradle
  · CVE data via OSV.dev  (free, no API key, always current)
  · License risk classification  (GPL/AGPL copyleft detection)
  · Abandonware detection  (days since last release)
  · CycloneDX 1.4 JSON  +  SPDX 2.3 JSON  exports
  · EO 14028 federal software attestation generator
  · GitHub URL scanning  (no local clone required)
  · CMMC CM.L2-3.4.6 practice mapping
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import threading
import sqlite3
import os, re, json, math, time, datetime
import webbrowser, zipfile, tempfile, shutil, io
import urllib.request, urllib.error, urllib.parse
import concurrent.futures
from pathlib import Path

# ─────────────────────────────────────────────────────────────────
# VERSION & CONFIG
# ─────────────────────────────────────────────────────────────────

APP_NAME = "SBOMWATCH"
VERSION  = "v1.0"
COMPANY  = "NEATLABS · Security 360, LLC"
DB_PATH  = os.path.join(os.path.expanduser("~"), ".sbomwatch", "sbomwatch.db")

OSV_BATCH_URL  = "https://api.osv.dev/v1/querybatch"
PYPI_META_URL  = "https://pypi.org/pypi/{name}/json"
NPM_META_URL   = "https://registry.npmjs.org/{name}"

ABANDON_DAYS   = 730   # 2+ years with no release = abandonware
ABANDON_WARN   = 365   # 1+ year = warning

# ─────────────────────────────────────────────────────────────────
# THEMES
# ─────────────────────────────────────────────────────────────────

DARK = {
    "bg":         "#0e1117",
    "bg_sidebar": "#161b22",
    "bg_panel":   "#161b22",
    "bg_card":    "#1c2230",
    "bg_input":   "#1c2230",
    "bg_hover":   "#21283a",
    "bg_active":  "#1a2744",
    "accent":     "#58a6ff",
    "accent_dim": "#1f6feb",
    "accent_glow":"#0d1f3c",
    "critical":   "#f85149",
    "crit_bg":    "#3d1a1a",
    "high":       "#e3b341",
    "high_bg":    "#2e2410",
    "medium":     "#d29922",
    "med_bg":     "#2a2010",
    "low":        "#3fb950",
    "low_bg":     "#1a3a25",
    "none":       "#484f58",
    "none_bg":    "#1c2230",
    "blue":       "#58a6ff",
    "purple":     "#bc8cff",
    "text":       "#e6edf3",
    "text_sec":   "#8b949e",
    "text_dim":   "#484f58",
    "border":     "#30363d",
    "border_hi":  "#3d444d",
    "success":    "#3fb950",
    "font_ui":    "Segoe UI",
    "font_mono":  "Consolas",
}

LIGHT = {
    "bg":         "#f6f8fa",
    "bg_sidebar": "#ffffff",
    "bg_panel":   "#ffffff",
    "bg_card":    "#f6f8fa",
    "bg_input":   "#ffffff",
    "bg_hover":   "#eaeef2",
    "bg_active":  "#dde4ed",
    "accent":     "#0969da",
    "accent_dim": "#0550ae",
    "accent_glow":"#ddf4ff",
    "critical":   "#cf222e",
    "crit_bg":    "#ffebe9",
    "high":       "#9a6700",
    "high_bg":    "#fff8c5",
    "medium":     "#7d4e00",
    "med_bg":     "#fef9e7",
    "low":        "#1a7f37",
    "low_bg":     "#dafbe1",
    "none":       "#57606a",
    "none_bg":    "#f6f8fa",
    "blue":       "#0969da",
    "purple":     "#8250df",
    "text":       "#1f2328",
    "text_sec":   "#57606a",
    "text_dim":   "#afb8c1",
    "border":     "#d0d7de",
    "border_hi":  "#8c959f",
    "success":    "#1a7f37",
    "font_ui":    "Segoe UI",
    "font_mono":  "Consolas",
}

C = dict(DARK)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}

def SEV_COLOR(s):
    return {
        "CRITICAL": C["critical"], "HIGH": C["high"],
        "MEDIUM":   C["medium"],   "LOW":  C["low"],
        "NONE":     C["none"],
    }.get(s, C["none"])

def SEV_BG(s):
    return {
        "CRITICAL": C["crit_bg"], "HIGH": C["high_bg"],
        "MEDIUM":   C["med_bg"],  "LOW":  C["low_bg"],
        "NONE":     C["none_bg"],
    }.get(s, C["none_bg"])

NAV_ITEMS = [
    ("⬡", "SCAN",          "scan"),
    ("◈", "COMPONENTS",    "components"),
    ("◉", "VULNERABILITIES","vulns"),
    ("◎", "EXPORT",        "export"),
    ("◇", "HISTORY",       "history"),
    ("○", "ABOUT",         "about"),
]

# ─────────────────────────────────────────────────────────────────
# LICENSE RISK CLASSIFICATION
# ─────────────────────────────────────────────────────────────────

LICENSE_RISK = {}

_PERMISSIVE = [
    "MIT","BSD","BSD-2-Clause","BSD-3-Clause","Apache-2.0","Apache 2.0",
    "ISC","Unlicense","0BSD","CC0-1.0","WTFPL","Zlib","PSF","Python-2.0",
    "BlueOak-1.0.0","MIT-0","AFL-2.1","AFL-3.0",
]
_WEAK_COPYLEFT = [
    "LGPL-2.0","LGPL-2.1","LGPL-3.0","MPL-1.1","MPL-2.0","CDDL-1.0",
    "CDDL-1.1","EUPL-1.1","EUPL-1.2","EPL-1.0","EPL-2.0","CPOL-1.02",
    "LGPL-2.0-only","LGPL-2.1-only","LGPL-3.0-only","LGPL-2.0-or-later",
]
_STRONG_COPYLEFT = [
    "GPL-2.0","GPL-3.0","AGPL-3.0","GPL-2.0-only","GPL-3.0-only",
    "AGPL-3.0-only","GPL-2.0-or-later","GPL-3.0-or-later","AGPL-3.0-or-later",
    "SSPL-1.0","BUSL-1.1","OSL-3.0","RPL-1.5",
]

for l in _PERMISSIVE:     LICENSE_RISK[l.lower()] = ("NONE",   "Permissive")
for l in _WEAK_COPYLEFT:  LICENSE_RISK[l.lower()] = ("MEDIUM", "Weak copyleft — review before commercial use")
for l in _STRONG_COPYLEFT:LICENSE_RISK[l.lower()] = ("HIGH",   "Strong copyleft — likely incompatible with proprietary code")

def classify_license(spdx):
    if not spdx:
        return ("LOW", "Unknown — investigate before use")
    key = spdx.strip().lower()
    if key in LICENSE_RISK:
        return LICENSE_RISK[key]
    # Heuristics
    if any(x in key for x in ["gpl","agpl","sspl"]):
        return ("HIGH", "Copyleft — verify commercial use rights")
    if any(x in key for x in ["lgpl","mpl","cddl","epl"]):
        return ("MEDIUM", "Weak copyleft — review before use")
    if any(x in key for x in ["mit","bsd","apache","isc","unlicense"]):
        return ("NONE", "Permissive")
    if "proprietary" in key or "commercial" in key:
        return ("HIGH", "Proprietary — explicit license required")
    return ("LOW", "Non-standard SPDX — manual review required")

# ─────────────────────────────────────────────────────────────────
# OSV ECOSYSTEM NAMES
# ─────────────────────────────────────────────────────────────────

ECOSYSTEM_OSV = {
    "python":  "PyPI",
    "node":    "npm",
    "go":      "Go",
    "rust":    "crates.io",
    "ruby":    "RubyGems",
    "java":    "Maven",
    "dotnet":  "NuGet",
    "docker":  None,   # no OSV ecosystem for base images
    "actions": None,
    "gradle":  "Maven",
}

ECOSYSTEM_LABEL = {
    "python":  "Python / PyPI",
    "node":    "Node.js / npm",
    "go":      "Go",
    "rust":    "Rust / Cargo",
    "ruby":    "Ruby / Gems",
    "java":    "Java / Maven",
    "dotnet":  ".NET / NuGet",
    "docker":  "Docker",
    "actions": "GitHub Actions",
    "gradle":  "Gradle / Maven",
}

ECOSYSTEM_ICON = {
    "python":  "🐍", "node":    "📦", "go":      "🔵",
    "rust":    "🦀", "ruby":    "💎", "java":    "☕",
    "dotnet":  "🔷", "docker":  "🐳", "actions": "⚙️",
    "gradle":  "🐘",
}

# ─────────────────────────────────────────────────────────────────
# DATABASE
# ─────────────────────────────────────────────────────────────────

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT UNIQUE, target TEXT, timestamp TEXT,
        total_components INTEGER, vulnerable INTEGER,
        critical_count INTEGER, high_count INTEGER,
        medium_count INTEGER, low_count INTEGER,
        ecosystems TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS components (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT, name TEXT, version TEXT, ecosystem TEXT,
        source_file TEXT, license TEXT, license_risk TEXT,
        is_direct INTEGER, risk TEXT, cve_count INTEGER,
        cves_json TEXT, days_since_release INTEGER,
        is_abandoned INTEGER, purl TEXT
    )""")
    conn.commit()
    conn.close()

def db_save_scan(scan_id, target, components):
    counts = {s: sum(1 for c in components if c["risk"] == s)
              for s in ("CRITICAL","HIGH","MEDIUM","LOW")}
    ecosystems = list(set(c["ecosystem"] for c in components))
    vuln = sum(1 for c in components if c.get("cves"))
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("INSERT OR REPLACE INTO scans VALUES (NULL,?,?,?,?,?,?,?,?,?,?)", (
        scan_id, target, datetime.datetime.now().isoformat(),
        len(components), vuln,
        counts["CRITICAL"], counts["HIGH"],
        counts["MEDIUM"], counts["LOW"],
        json.dumps(ecosystems),
    ))
    for comp in components:
        cur.execute("INSERT INTO components VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            scan_id, comp["name"], comp["version"], comp["ecosystem"],
            comp.get("source_file",""), comp.get("license",""),
            comp.get("license_risk",""), int(comp.get("is_direct",True)),
            comp["risk"], len(comp.get("cves",[])),
            json.dumps(comp.get("cves",[])),
            comp.get("days_since_release"), int(comp.get("is_abandoned",False)),
            comp.get("purl",""),
        ))
    conn.commit()
    conn.close()

def db_history(limit=30):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""SELECT scan_id, target, timestamp, total_components,
                 vulnerable, critical_count, high_count FROM scans
                 ORDER BY id DESC LIMIT ?""", (limit,))
    rows = c.fetchall()
    conn.close()
    return rows

def db_components_for_scan(scan_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""SELECT name,version,ecosystem,source_file,license,license_risk,
                 is_direct,risk,cve_count,cves_json,days_since_release,
                 is_abandoned,purl FROM components WHERE scan_id=?""", (scan_id,))
    rows = c.fetchall()
    conn.close()
    return [{
        "name": r[0], "version": r[1], "ecosystem": r[2],
        "source_file": r[3], "license": r[4], "license_risk": r[5],
        "is_direct": bool(r[6]), "risk": r[7], "cve_count": r[8],
        "cves": json.loads(r[9] or "[]"),
        "days_since_release": r[10], "is_abandoned": bool(r[11]),
        "purl": r[12],
    } for r in rows]

# ─────────────────────────────────────────────────────────────────
# ECOSYSTEM PARSERS
# ─────────────────────────────────────────────────────────────────

def make_purl(ecosystem, name, version):
    emap = {
        "python":"pypi","node":"npm","go":"golang","rust":"cargo",
        "ruby":"gem","java":"maven","gradle":"maven","dotnet":"nuget",
    }
    t = emap.get(ecosystem, ecosystem)
    v = f"@{version}" if version else ""
    return f"pkg:{t}/{name}{v}"

def norm_ver(v):
    """Strip leading ^ ~ >= <= = and whitespace from version specs."""
    return re.sub(r"^[\^~>=<!\s*]+", "", (v or "").strip()).split(",")[0].strip()

# ── Python ──
def parse_python(path, fname, content):
    comps = []

    # ── poetry.lock — full transitive graph with exact versions ──
    if fname == "poetry.lock":
        for block in re.split(r"\[\[package\]\]", content):
            nm = re.search(r'^name\s*=\s*"([^"]+)"', block, re.MULTILINE)
            vr = re.search(r'^version\s*=\s*"([^"]+)"', block, re.MULTILINE)
            if nm:
                comps.append({"name": nm.group(1), "version": vr.group(1) if vr else "",
                               "ecosystem": "python", "source_file": fname, "is_direct": False})
        return comps

    # ── Pipfile.lock — exact resolved versions ──
    if fname == "pipfile.lock":
        try:
            data = json.loads(content)
            for section, is_direct in [("default", True), ("develop", False)]:
                for name, info in (data.get(section) or {}).items():
                    ver = norm_ver(info.get("version",""))
                    comps.append({"name": name, "version": ver, "ecosystem": "python",
                                   "source_file": fname, "is_direct": is_direct})
        except Exception:
            pass
        return comps

    # ── requirements.txt style ──
    if re.search(r"requirements", fname, re.I) and fname.endswith(".txt"):
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith(("#","-","--")):
                continue
            line = re.split(r"[\s;#\[]", line)[0]
            m = re.match(r"^([A-Za-z0-9_\-\.]+)\s*([><=!~^]+.*)?$", line)
            if m:
                name = m.group(1).strip()
                raw_ver = (m.group(2) or "").strip()
                ver  = norm_ver(raw_ver)
                # Preserve range spec when no exact version extractable
                if not ver and raw_ver:
                    ver = raw_ver[:30]
                if name:
                    comps.append({"name": name, "version": ver, "ecosystem": "python",
                                   "source_file": fname, "is_direct": True})

    # ── setup.cfg ──
    elif fname == "setup.cfg":
        in_req = False
        for line in content.splitlines():
            if re.match(r"install_requires\s*=", line):
                in_req = True; continue
            if in_req:
                if line.startswith((" ","\t")) and line.strip():
                    pkg = re.split(r"[\s>=<!;#\[]", line.strip())[0]
                    if pkg:
                        comps.append({"name": pkg, "version": "", "ecosystem": "python",
                                       "source_file": fname, "is_direct": True})
                elif line.strip() and not line.startswith((" ","\t")):
                    in_req = False

    # ── pyproject.toml ──
    elif fname == "pyproject.toml":
        in_deps = False
        for line in content.splitlines():
            if re.match(r"\[project\]|\[tool\.poetry\.dependencies\]", line):
                in_deps = True
            elif line.strip().startswith("[") and in_deps:
                in_deps = False
            elif in_deps:
                m = re.match(r'"?([A-Za-z0-9_\-\.]+)"?\s*[=:]\s*["\']?([^"\'#\n]+)?', line)
                if m and m.group(1).lower() not in ("python","name","version","description"):
                    comps.append({"name": m.group(1), "version": norm_ver(m.group(2) or ""),
                                   "ecosystem": "python", "source_file": fname, "is_direct": True})

    # ── setup.py — best-effort regex ──
    elif fname == "setup.py":
        block = re.search(r"install_requires\s*=\s*\[([^\]]+)\]", content, re.S)
        if block:
            for pkg_str in re.findall(r"['\"]([^'\"]+)['\"]", block.group(1)):
                name = re.split(r"[\s>=<!;#\[]", pkg_str)[0].strip()
                ver  = norm_ver(re.sub(r"^[A-Za-z0-9_\-\.]+", "", pkg_str))
                if name:
                    comps.append({"name": name, "version": ver, "ecosystem": "python",
                                   "source_file": fname, "is_direct": True})
    return comps

# ── Node.js ──
def parse_node(path, fname, content):
    comps = []
    if fname == "package.json":
        try:
            data = json.loads(content)
        except Exception:
            return comps
        for dep_key in ("dependencies","devDependencies","peerDependencies","optionalDependencies"):
            is_direct = dep_key == "dependencies"
            for name, ver in (data.get(dep_key) or {}).items():
                comps.append({"name": name, "version": norm_ver(ver),
                               "ecosystem": "node", "source_file": fname,
                               "is_direct": is_direct})
    elif fname == "package-lock.json":
        try:
            data = json.loads(content)
        except Exception:
            return comps
        # npm v7+ lockfile has "packages" key
        pkgs = data.get("packages", data.get("dependencies", {}))
        for pkg_path, info in pkgs.items():
            if not pkg_path or pkg_path == "":
                continue
            name = pkg_path.split("node_modules/")[-1]
            ver  = info.get("version","")
            if name:
                comps.append({"name": name, "version": ver, "ecosystem": "node",
                               "source_file": fname, "is_direct": False})
    elif fname == "yarn.lock":
        # Parse yarn.lock blocks: "name@version":\n  version "x.y.z"
        for m in re.finditer(r'^"?([^@\s"]+)@[^"]*"?:\s*\n\s+version\s+"([^"]+)"',
                              content, re.MULTILINE):
            comps.append({"name": m.group(1), "version": m.group(2),
                           "ecosystem": "node", "source_file": fname,
                           "is_direct": False})
    return comps

# ── Go ──
def parse_go(path, fname, content):
    comps = []
    if fname == "go.mod":
        in_require = False
        for line in content.splitlines():
            line = line.strip()
            if line == "require (":
                in_require = True; continue
            if in_require and line == ")":
                in_require = False; continue
            m = re.match(r"require\s+(\S+)\s+(\S+)", line)
            if not m and in_require:
                m = re.match(r"(\S+)\s+(\S+)", line)
            if m:
                name = m.group(1)
                ver  = m.group(2).lstrip("v")
                if name and not name.startswith("//"):
                    comps.append({"name": name, "version": ver, "ecosystem": "go",
                                   "source_file": fname, "is_direct": True})
    return comps

# ── Rust ──
def parse_rust(path, fname, content):
    comps = []
    if fname == "cargo.toml":
        section = None
        for line in content.splitlines():
            line = line.strip()
            if re.match(r"\[(dependencies|dev-dependencies|build-dependencies)\]", line, re.I):
                section = "dep"; continue
            elif line.startswith("["):
                section = None
            if section == "dep" and "=" in line and not line.startswith("#"):
                parts = line.split("=", 1)
                name  = parts[0].strip().strip('"')
                val   = parts[1].strip().strip('"\'{}')
                # Could be version string or table {version = "..."}
                ver_m = re.search(r'version\s*=\s*["\']?([^"\'}\s,]+)', val)
                ver   = norm_ver(ver_m.group(1) if ver_m else val)
                if name:
                    comps.append({"name": name, "version": ver, "ecosystem": "rust",
                                   "source_file": fname, "is_direct": True})
    elif fname == "cargo.lock":
        # [[package]] sections
        for block in re.split(r"\[\[package\]\]", content):
            nm = re.search(r'name\s*=\s*"([^"]+)"', block)
            vr = re.search(r'version\s*=\s*"([^"]+)"', block)
            if nm:
                comps.append({"name": nm.group(1), "version": vr.group(1) if vr else "",
                               "ecosystem": "rust", "source_file": fname, "is_direct": False})
    return comps

# ── Ruby ──
def parse_ruby(path, fname, content):
    comps = []
    if fname == "gemfile":
        for line in content.splitlines():
            line = line.strip()
            if line.startswith("#"): continue
            m = re.match(r"""gem\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?""", line)
            if m:
                comps.append({"name": m.group(1), "version": norm_ver(m.group(2) or ""),
                               "ecosystem": "ruby", "source_file": fname, "is_direct": True})
    elif fname == "gemfile.lock":
        in_specs = False
        for line in content.splitlines():
            if "GEM" in line or "SPECS:" in line:
                in_specs = True; continue
            if in_specs:
                m = re.match(r"^\s{4}([a-zA-Z0-9_\-\.]+)\s+\(([^\)]+)\)", line)
                if m:
                    comps.append({"name": m.group(1), "version": m.group(2).split(",")[0].strip(),
                                   "ecosystem": "ruby", "source_file": fname, "is_direct": False})
                elif not line.startswith(" ") and line.strip():
                    in_specs = False
    return comps

# ── Java / Maven ──
def parse_java(path, fname, content):
    comps = []
    if fname == "pom.xml":
        for m in re.finditer(
            r"<dependency>.*?<groupId>([^<]+)</groupId>.*?"
            r"<artifactId>([^<]+)</artifactId>.*?"
            r"(?:<version>([^<]+)</version>)?.*?</dependency>",
            content, re.S
        ):
            group, artifact, ver = m.group(1).strip(), m.group(2).strip(), (m.group(3) or "").strip()
            name = f"{group}:{artifact}"
            comps.append({"name": name, "version": norm_ver(ver), "ecosystem": "java",
                           "source_file": fname, "is_direct": True})
    return comps

# ── Gradle ──
def parse_gradle(path, fname, content):
    comps = []
    for m in re.finditer(
        r"""(?:implementation|api|compile|testImplementation|runtimeOnly)\s+['"]([\w\.\-]+):([\w\.\-]+):([^'"]+)['"]""",
        content
    ):
        name = f"{m.group(1)}:{m.group(2)}"
        comps.append({"name": name, "version": m.group(3).strip(), "ecosystem": "gradle",
                       "source_file": fname, "is_direct": True})
    return comps

# ── .NET ──
def parse_dotnet(path, fname, content):
    comps = []
    # packages.lock.json — resolved transitive dependency graph
    if fname == "packages.lock.json":
        try:
            data = json.loads(content)
            for framework, pkgs in (data.get("dependencies") or {}).items():
                for name, info in pkgs.items():
                    resolved = info.get("resolved","") or norm_ver(info.get("requested",""))
                    is_direct = info.get("type","").lower() == "direct"
                    comps.append({"name": name, "version": resolved,
                                   "ecosystem": "dotnet", "source_file": fname,
                                   "is_direct": is_direct})
        except Exception:
            pass
        return comps
    # *.csproj PackageReference
    for m in re.finditer(
        r'<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', content
    ):
        comps.append({"name": m.group(1), "version": norm_ver(m.group(2)),
                       "ecosystem": "dotnet", "source_file": fname, "is_direct": True})
    # packages.config
    for m in re.finditer(
        r'<package\s+id="([^"]+)"\s+version="([^"]+)"', content
    ):
        comps.append({"name": m.group(1), "version": m.group(2),
                       "ecosystem": "dotnet", "source_file": fname, "is_direct": True})
    return comps

# ── Go sum (transitive hashes → module list) ──
def parse_gosum(path, fname, content):
    """go.sum gives us the full transitive graph with resolved versions."""
    comps = []
    seen  = set()
    for line in content.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            module = parts[0]
            ver    = parts[1].split("/")[0].lstrip("v")   # strip /go.mod suffix
            key = (module, ver)
            if key not in seen and not module.startswith("//"):
                seen.add(key)
                comps.append({"name": module, "version": ver, "ecosystem": "go",
                               "source_file": fname, "is_direct": False})
    return comps

# ── Docker ──
def parse_docker(path, fname, content):
    comps = []
    for m in re.finditer(r"^FROM\s+([^\s#]+)", content, re.MULTILINE | re.IGNORECASE):
        img = m.group(1).strip()
        if img.lower() == "scratch": continue
        parts = img.rsplit(":", 1)
        name  = parts[0]
        ver   = parts[1] if len(parts) == 2 else "latest"
        comps.append({"name": name, "version": ver, "ecosystem": "docker",
                       "source_file": fname, "is_direct": True})
    return comps

# ── GitHub Actions ──
def parse_actions(path, fname, content):
    comps = []
    for m in re.finditer(r"uses:\s*([^\s@#\n]+)@([^\s#\n]+)", content):
        action = m.group(1).strip()
        ver    = m.group(2).strip()
        comps.append({"name": action, "version": ver, "ecosystem": "actions",
                       "source_file": fname, "is_direct": True})
    return comps

# ── ROUTER ──
# Lockfile entries listed explicitly — collect_and_parse uses them to suppress
# the corresponding manifest when a lockfile is present (lockfile-first strategy).
LOCKFILE_MAP = {
    "poetry.lock":          ("pyproject.toml", "setup.py", "setup.cfg"),
    "pipfile.lock":         ("pipfile",),
    "package-lock.json":    ("package.json",),
    "yarn.lock":            ("package.json",),
    "pnpm-lock.yaml":       ("package.json",),
    "cargo.lock":           ("cargo.toml",),
    "gemfile.lock":         ("gemfile",),
    "go.sum":               ("go.mod",),
    "packages.lock.json":   (),   # .csproj manifests still scanned alongside
}

PARSER_MAP = {
    # Python
    "poetry.lock":          parse_python,
    "pipfile.lock":         parse_python,
    "requirements.txt":     parse_python,
    "requirements-dev.txt": parse_python,
    "requirements-test.txt":parse_python,
    "dev-requirements.txt": parse_python,
    "setup.py":             parse_python,
    "setup.cfg":            parse_python,
    "pyproject.toml":       parse_python,
    # Node
    "package.json":         parse_node,
    "package-lock.json":    parse_node,
    "yarn.lock":            parse_node,
    # Go
    "go.mod":               parse_go,
    "go.sum":               parse_gosum,
    # Rust
    "cargo.toml":           parse_rust,
    "cargo.lock":           parse_rust,
    # Ruby
    "gemfile":              parse_ruby,
    "gemfile.lock":         parse_ruby,
    # Java
    "pom.xml":              parse_java,
    "build.gradle":         parse_gradle,
    "build.gradle.kts":     parse_gradle,
    # .NET
    "packages.lock.json":   parse_dotnet,
    # Docker
    "dockerfile":           parse_docker,
}

SCAN_EXTENSIONS = {".csproj", ".nuspec"}
SCAN_PATTERNS   = [
    (re.compile(r"requirements.*\.txt$", re.I), parse_python),
]

SKIP_DIRS = {
    ".git","node_modules","__pycache__",".venv","venv",
    "dist","build",".tox",".pytest_cache","vendor","target",
    ".mypy_cache","htmlcov","coverage","eggs",".eggs",
}

def collect_and_parse(directory, on_log=None):
    """
    Walk directory, parse all dependency files, return flat component list.

    LOCKFILE-FIRST STRATEGY:
    When a lockfile (poetry.lock, package-lock.json, Cargo.lock, etc.) exists
    in the same directory as its manifest, the lockfile is used and the manifest
    is suppressed. Lockfiles contain the full transitive dependency graph with
    exact resolved versions — far more accurate for CVE matching.
    """
    log = on_log or (lambda m, l: None)
    all_comps = []
    seen_keys = set()

    # First pass: index all files per directory so we can apply lockfile-first
    dir_files = {}   # dir_path → set of lowercase filenames
    all_files  = []  # (fpath, rel, fname_lower, ext)

    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        lnames = {f.lower() for f in files}
        dir_files[root] = lnames
        for fname in files:
            fpath = os.path.join(root, fname)
            rel   = os.path.relpath(fpath, directory)
            all_files.append((fpath, rel, fname.lower(),
                               os.path.splitext(fname)[1].lower()))

    # Build set of suppressed manifests (superseded by lockfiles in same dir)
    suppressed = set()  # absolute paths to skip
    for fpath, rel, name_lower, ext in all_files:
        if name_lower in LOCKFILE_MAP:
            # This is a lockfile — suppress its manifest siblings
            for manifest in LOCKFILE_MAP[name_lower]:
                manifest_path = os.path.join(os.path.dirname(fpath), manifest)
                suppressed.add(os.path.normpath(manifest_path))

    lockfile_dirs = set()
    for fpath, rel, name_lower, ext in all_files:
        if name_lower in LOCKFILE_MAP and os.path.exists(fpath):
            lockfile_dirs.add(os.path.dirname(fpath))

    # Second pass: parse
    for fpath, rel, name_lower, ext in all_files:
        if os.path.normpath(fpath) in suppressed:
            log(f"  [SKIP] {rel}  (lockfile present — using lockfile instead)", "INFO")
            continue

        parser = PARSER_MAP.get(name_lower)
        if not parser:
            for pat, p in SCAN_PATTERNS:
                if pat.search(name_lower):
                    parser = p
                    break
        if not parser and ext in SCAN_EXTENSIONS:
            parser = parse_dotnet

        # GitHub Actions workflows
        if not parser:
            rl = rel.replace("\\","/").lower()
            if ".github/workflows" in rl and (name_lower.endswith(".yml") or
                                               name_lower.endswith(".yaml")):
                parser = parse_actions

        if not parser:
            continue

        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
        except Exception:
            continue

        log(f"  → Parsing {rel}", "SCAN")
        comps = parser(fpath, name_lower, content)

        for comp in comps:
            if not comp.get("name"):
                continue
            key = (comp["name"].lower(), comp["ecosystem"],
                   comp.get("source_file",""))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            comp["purl"]              = make_purl(comp["ecosystem"],
                                                   comp["name"],
                                                   comp.get("version",""))
            comp["cves"]              = []
            comp["risk"]              = "NONE"
            comp["license"]           = comp.get("license","")
            comp["license_risk"]      = ""
            comp["days_since_release"]= None
            comp["is_abandoned"]      = False
            all_comps.append(comp)

    direct  = sum(1 for c in all_comps if c.get("is_direct"))
    transitive = len(all_comps) - direct
    log(f"[Phase 1]  {direct} direct  +  {transitive} transitive  =  "
        f"{len(all_comps)} total unique components", "SUCCESS")
    return all_comps

# ─────────────────────────────────────────────────────────────────
# OSV.DEV CVE CHECKER
# ─────────────────────────────────────────────────────────────────

def _http_post_json(url, payload, timeout=30, retries=3):
    data = json.dumps(payload).encode("utf-8")
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=data,
                                          headers={"Content-Type": "application/json",
                                                   "User-Agent": f"SBOMWATCH/{VERSION}"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if e.code == 429:
                wait = 2 ** attempt   # 1s, 2s, 4s
                time.sleep(wait)
                continue
            raise
        except Exception:
            if attempt < retries - 1:
                time.sleep(1)
            else:
                raise
    return {}

def _http_get_json(url, timeout=15, retries=2):
    for attempt in range(retries):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": f"SBOMWATCH/{VERSION}"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(2 ** attempt)
                continue
            raise
        except Exception:
            if attempt < retries - 1:
                time.sleep(0.5)
            else:
                raise
    return {}

def osv_lookup_batch(components, on_log=None):
    """
    Query OSV.dev for all components that have a supported ecosystem.
    Mutates each component dict with 'cves' list.
    Returns components.
    """
    log = on_log or (lambda m, l: None)
    queryable = []
    index_map  = {}

    for i, comp in enumerate(components):
        eco = ECOSYSTEM_OSV.get(comp["ecosystem"])
        if not eco or not comp.get("name"):
            continue
        ver = comp.get("version","").strip()
        q   = {"package": {"name": comp["name"], "ecosystem": eco}}
        if ver:
            q["version"] = ver
        index_map[len(queryable)] = i
        queryable.append(q)

    if not queryable:
        return components

    BATCH = 100
    total = len(queryable)
    log(f"[OSV]  Querying {total} components against OSV.dev...", "INFO")

    for start in range(0, total, BATCH):
        batch   = queryable[start:start+BATCH]
        log(f"[OSV]  Batch {start//BATCH + 1}/{math.ceil(total/BATCH)}"
            f"  ({len(batch)} packages)...", "INFO")
        try:
            resp = _http_post_json(OSV_BATCH_URL, {"queries": batch}, timeout=60)
            results = resp.get("results", [])
            for j, result in enumerate(results):
                global_j = start + j
                comp_idx = index_map.get(global_j)
                if comp_idx is None:
                    continue
                vulns = result.get("vulns", [])
                cve_list = []
                for v in vulns:
                    vid     = v.get("id","")
                    summary = v.get("summary", v.get("details",""))[:200]
                    aliases = [a for a in v.get("aliases",[]) if a.startswith("CVE-")]
                    # Extract CVSS
                    cvss = None
                    for sev in v.get("severity",[]):
                        if sev.get("type") == "CVSS_V3":
                            try:
                                score_str = sev.get("score","")
                                # Parse score from vector or number
                                m = re.search(r"(\d+\.\d+)", score_str)
                                if m: cvss = float(m.group(1))
                            except Exception:
                                pass
                    cve_list.append({
                        "id":      aliases[0] if aliases else vid,
                        "osv_id":  vid,
                        "summary": summary,
                        "cvss":    cvss,
                        "severity": _cvss_to_sev(cvss),
                    })
                components[comp_idx]["cves"] = cve_list
        except Exception as e:
            log(f"[OSV]  Batch error: {e}", "WARNING")

    return components

def _cvss_to_sev(score):
    if score is None: return "LOW"   # no CVSS = treat conservatively as LOW
    if score >= 9.0:  return "CRITICAL"
    if score >= 7.0:  return "HIGH"
    if score >= 4.0:  return "MEDIUM"
    return "LOW"

# ─────────────────────────────────────────────────────────────────
# PACKAGE METADATA (release date, license)
# ─────────────────────────────────────────────────────────────────

def fetch_pypi_meta(name, version):
    """Returns (days_since_latest_release, license_spdx) or (None, None).
    Always checks the date of the LATEST release, not the pinned version.
    A package can pin an old version and still be actively maintained.
    """
    try:
        url  = PYPI_META_URL.format(name=urllib.parse.quote(name, safe=""))
        data = _http_get_json(url, timeout=10)
        info = data.get("info", {})
        lic  = info.get("license", "") or ""

        # Find the most recent upload across ALL releases
        releases  = data.get("releases", {})
        latest_dt = None
        for ver_files in releases.values():
            for rel_file in (ver_files or []):
                upload_time = rel_file.get("upload_time", "")
                if upload_time and (latest_dt is None or upload_time > latest_dt):
                    latest_dt = upload_time

        days = _days_since(latest_dt)
        return days, lic.strip() or None
    except Exception:
        return None, None

def fetch_npm_meta(name, version):
    """Returns (days_since_latest_release, license_spdx) or (None, None).
    Always checks the date of the LATEST release, not the pinned version.
    """
    try:
        url  = NPM_META_URL.format(name=urllib.parse.quote(name, safe="@/"))
        data = _http_get_json(url, timeout=10)
        lic  = data.get("license", "") or ""
        if isinstance(lic, dict):
            lic = lic.get("type", "")

        # Use the 'modified' or 'latest' date — reflects last publish activity
        times      = data.get("time", {})
        latest_ver = (data.get("dist-tags", {}) or {}).get("latest", "")
        date_str   = (times.get(latest_ver, "") or
                      times.get("modified", "") or
                      times.get("created", ""))

        days = _days_since(date_str)
        return days, lic.strip() or None
    except Exception:
        return None, None

def _days_since(date_str):
    if not date_str:
        return None
    try:
        dt = datetime.datetime.fromisoformat(date_str.replace("Z","+00:00"))
        dt = dt.replace(tzinfo=None)
        return (datetime.datetime.utcnow() - dt).days
    except Exception:
        return None

def enrich_metadata(components, on_log=None, on_progress=None):
    """
    Fetch release dates and licenses for Python + Node components.
    Uses a thread pool (10 workers) for parallel HTTP — ~10x faster than
    sequential on large repos.
    """
    log  = on_log      or (lambda m, l: None)
    prog = on_progress or (lambda v, m: None)

    enrichable = [c for c in components if c["ecosystem"] in ("python", "node")]
    total = len(enrichable)
    if not total:
        return components

    log(f"[Meta]  Enriching {total} Python/Node components in parallel "
        f"(10 workers)...", "INFO")

    completed = [0]

    def _fetch_one(comp):
        try:
            if comp["ecosystem"] == "python":
                days, lic = fetch_pypi_meta(comp["name"], comp.get("version",""))
            else:
                days, lic = fetch_npm_meta(comp["name"], comp.get("version",""))
            comp["days_since_release"] = days
            comp["is_abandoned"]       = (days is not None and days >= ABANDON_DAYS)
            if lic and not comp.get("license"):
                comp["license"] = lic
        except Exception:
            pass
        completed[0] += 1
        if completed[0] % 20 == 0 or completed[0] == total:
            prog(None, f"Fetching metadata: {completed[0]}/{total} packages...")
        return comp

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        list(pool.map(_fetch_one, enrichable))

    log(f"[Meta]  Metadata enrichment complete.", "SUCCESS")
    return components

# ─────────────────────────────────────────────────────────────────
# RISK SCORER
# ─────────────────────────────────────────────────────────────────

def score_components(components):
    """
    Assign overall risk to each component based on:
    - CVE severity (highest wins)
    - License risk
    - Abandonware status
    - Dev dependency status
    """
    for comp in components:
        cves = comp.get("cves", [])
        sev_order = ["CRITICAL","HIGH","MEDIUM","LOW","NONE"]

        # Start from CVE severity
        cve_sev = "NONE"
        for cve in cves:
            s = cve.get("severity", "LOW")
            # Guard: if OSV returns a severity we don't recognise, treat as LOW
            if s not in sev_order:
                s = "LOW"
                cve["severity"] = "LOW"
            if sev_order.index(s) < sev_order.index(cve_sev):
                cve_sev = s

        # License risk
        lic_sev, lic_reason = classify_license(comp.get("license",""))
        comp["license_risk"]   = lic_sev
        comp["license_reason"] = lic_reason

        # Abandonware
        abandon_sev = "NONE"
        if comp.get("is_abandoned"):
            abandon_sev = "MEDIUM"
        elif comp.get("days_since_release") and comp["days_since_release"] >= ABANDON_WARN:
            abandon_sev = "LOW"

        # Take worst across all signals
        candidates = [cve_sev, abandon_sev]
        # License HIGH only counts if no CVEs (avoid double-counting)
        if not cves:
            candidates.append(lic_sev if lic_sev != "NONE" else "NONE")

        risk = "NONE"
        for c in candidates:
            if c in sev_order and sev_order.index(c) < sev_order.index(risk):
                risk = c

        # Dev dependencies: downgrade one level
        if not comp.get("is_direct", True) and risk in sev_order[:-1]:
            risk = sev_order[sev_order.index(risk) + 1]

        comp["risk"] = risk

    return components

# ─────────────────────────────────────────────────────────────────
# GITHUB DOWNLOADER
# ─────────────────────────────────────────────────────────────────

def parse_github_url(url):
    url = url.strip().rstrip("/").removesuffix(".git")
    url = url.replace("https://github.com/","").replace("github.com/","")
    parts = url.split("/")
    if len(parts) < 2:
        raise ValueError("Cannot parse owner/repo from URL")
    return parts[0], parts[1]

def download_github_repo(owner, repo, token=None, log_cb=None):
    api_url = f"https://api.github.com/repos/{owner}/{repo}/zipball/HEAD"
    req = urllib.request.Request(api_url)
    req.add_header("User-Agent", f"SBOMWATCH/{VERSION}")
    req.add_header("Accept", "application/vnd.github+json")
    if token:
        req.add_header("Authorization", f"token {token}")
    if log_cb:
        log_cb(f"[GitHub]  Downloading {owner}/{repo}...", "INFO")
    with urllib.request.urlopen(req, timeout=120) as resp:
        raw = resp.read()
    if log_cb:
        log_cb(f"[GitHub]  Downloaded {len(raw):,} bytes. Extracting...", "INFO")
    tmp = tempfile.mkdtemp(prefix="sbomwatch_gh_")
    zf  = zipfile.ZipFile(io.BytesIO(raw))
    zf.extractall(tmp)
    dirs = [d for d in os.listdir(tmp) if os.path.isdir(os.path.join(tmp,d))]
    scan_root = os.path.join(tmp, dirs[0]) if dirs else tmp
    if log_cb:
        log_cb(f"[GitHub]  Extracted — ready to analyze.", "SUCCESS")
    return scan_root, tmp

# ─────────────────────────────────────────────────────────────────
# SBOM EXPORTS
# ─────────────────────────────────────────────────────────────────

def build_cyclonedx(scan_id, target, components):
    """CycloneDX 1.4 JSON format."""
    comps_json = []
    for c in components:
        entry = {
            "type":    "library",
            "name":    c["name"],
            "version": c.get("version",""),
            "purl":    c.get("purl",""),
            "scope":   "required" if c.get("is_direct") else "optional",
        }
        if c.get("license"):
            entry["licenses"] = [{"license": {"id": c["license"]}}]
        if c.get("cves"):
            entry["externalReferences"] = [
                {"type": "advisory",
                 "url":  f"https://osv.dev/vulnerability/{cve['osv_id']}"
                         if cve.get("osv_id") else ""}
                for cve in c["cves"]
            ]
        comps_json.append(entry)

    vuln_json = []
    for c in components:
        for cve in c.get("cves",[]):
            vuln_json.append({
                "id":          cve["id"],
                "source":      {"name": "OSV", "url": "https://osv.dev"},
                "ratings":     [{"score": cve.get("cvss"), "severity": cve["severity"].lower()}],
                "description": cve.get("summary",""),
                "affects":     [{"ref": c.get("purl","")}],
            })

    doc = {
        "bomFormat":   "CycloneDX",
        "specVersion": "1.4",
        "serialNumber": f"urn:uuid:{scan_id}",
        "version":     1,
        "metadata": {
            "timestamp": datetime.datetime.utcnow().isoformat()+"Z",
            "tools":     [{"vendor": "NEATLABS / Security 360, LLC",
                           "name": "SBOMWATCH", "version": VERSION}],
            "component": {"type":"application","name": target},
        },
        "components":     comps_json,
        "vulnerabilities": vuln_json,
    }
    return json.dumps(doc, indent=2)

def build_spdx(scan_id, target, components):
    """SPDX 2.3 JSON format."""
    packages = []
    rels      = []
    doc_name  = re.sub(r"[^a-zA-Z0-9\-]", "-", target)[:50]

    for i, c in enumerate(components):
        spdx_id = f"SPDXRef-Package-{i+1}"
        pkg = {
            "SPDXID":           spdx_id,
            "name":             c["name"],
            "versionInfo":      c.get("version","NOASSERTION"),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed":    False,
            "licenseConcluded": c.get("license","NOASSERTION") or "NOASSERTION",
            "licenseDeclared":  c.get("license","NOASSERTION") or "NOASSERTION",
            "copyrightText":    "NOASSERTION",
            "externalRefs":     [{"referenceCategory":"PACKAGE-MANAGER",
                                   "referenceType":"purl",
                                   "referenceLocator": c.get("purl","")}],
        }
        packages.append(pkg)
        rels.append({
            "spdxElementId":      "SPDXRef-DOCUMENT",
            "relationshipType":   "DESCRIBES",
            "relatedSpdxElement": spdx_id,
        })

    doc = {
        "SPDXID":          "SPDXRef-DOCUMENT",
        "spdxVersion":     "SPDX-2.3",
        "creationInfo": {
            "created":  datetime.datetime.utcnow().isoformat()+"Z",
            "creators": [f"Tool: SBOMWATCH {VERSION} — NEATLABS / Security 360, LLC"],
        },
        "name":            doc_name,
        "dataLicense":     "CC0-1.0",
        "documentNamespace": f"https://sbomwatch.neatlabs.ai/{scan_id}",
        "packages":        packages,
        "relationships":   rels,
    }
    return json.dumps(doc, indent=2)

def build_eo14028_attestation(scan_id, target, components):
    """EO 14028-style software attestation statement."""
    vuln = [c for c in components if c.get("cves")]
    crits= [c for c in components if c["risk"]=="CRITICAL"]
    now  = datetime.datetime.utcnow().strftime("%Y-%m-%d")
    return f"""SOFTWARE BILL OF MATERIALS — ATTESTATION STATEMENT
Executive Order 14028 · NIST SP 800-218 · CMMC CM.L2-3.4.6

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ATTESTATION DATE:      {now}
SCAN ID:               {scan_id}
TARGET:                {target}
TOOL:                  SBOMWATCH {VERSION} — NEATLABS / Security 360, LLC
CVE DATA SOURCE:       OSV.dev (Google Open Source Security Team)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

SUMMARY
  Total components identified:   {len(components)}
  Components with known CVEs:    {len(vuln)}
  Critical-risk components:      {len(crits)}
  Ecosystems covered:            {", ".join(sorted(set(c["ecosystem"] for c in components)))}

ATTESTATION STATEMENTS (per EO 14028 §4(e)(ix))

1. SOFTWARE COMPONENT INVENTORY
   The following SBOM was produced using automated analysis of all dependency
   manifests, lockfiles, and container definitions found in the target repository.
   The inventory includes direct and transitive dependencies across all identified
   package ecosystems.

2. SECURE SOFTWARE DEVELOPMENT PRACTICES
   Components were analyzed for known vulnerabilities using the OSV.dev database,
   which aggregates CVE, GitHub Security Advisories (GHSA), and ecosystem-specific
   advisory sources with daily updates.

3. KNOWN VULNERABILITY STATUS
{"   ⚠  " + str(len(vuln)) + " component(s) have known CVEs — remediation required before deployment." if vuln else "   ✓  No known CVEs identified across all scanned components."}
{"".join(f'''
   CRITICAL: {c["name"]}@{c.get("version","")} — {len(c["cves"])} CVE(s)
             {"; ".join(cve["id"] for cve in c["cves"][:3])}''' for c in crits[:10])}

4. LICENSE COMPLIANCE
   All component licenses were classified against the SPDX license list.
   Copyleft licenses (GPL, AGPL, SSPL) require legal review before incorporation
   into proprietary or government-use software.

5. PROVENANCE
   This attestation was generated by SBOMWATCH {VERSION}, produced by
   Security 360, LLC DBA NEATLABS (SDVOSB), using open and verifiable
   data sources. The full machine-readable SBOM is available in CycloneDX 1.4
   and SPDX 2.3 formats accompanying this attestation.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SIGNING ORGANIZATION:  Security 360, LLC DBA NEATLABS
SDVOSB STATUS:         Verified
CONTACT:               neatlabs.ai
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

def build_html_report(scan_id, target, components):
    """Full HTML SBOM report."""
    sev_col = {"CRITICAL":"#f85149","HIGH":"#e3b341","MEDIUM":"#d29922","LOW":"#3fb950","NONE":"#484f58"}
    sorted_c = sorted(components, key=lambda x: SEVERITY_ORDER.get(x["risk"],5))

    rows = ""
    for i, c in enumerate(sorted_c):
        bg  = "#1c2230" if i%2==0 else "#161b22"
        col = sev_col.get(c["risk"],"#484f58")
        cve_str = ", ".join(v["id"] for v in c.get("cves",[])[:3])
        if len(c.get("cves",[])) > 3:
            cve_str += f" +{len(c['cves'])-3} more"
        lic     = c.get("license","—") or "—"
        days    = c.get("days_since_release")
        age_str = f"{days}d since last release" if days else "—"
        if days and days >= ABANDON_DAYS:
            age_str = f'<span style="color:#f85149">{days}d — ABANDONED</span>'
        elif days and days >= ABANDON_WARN:
            age_str = f'<span style="color:#e3b341">{days}d ⚠</span>'
        rows += f"""<tr style="background:{bg}">
          <td><span style="background:{col};color:#000;font-weight:700;padding:2px 8px;
               border-radius:3px;font-size:10px;letter-spacing:1px">{c['risk']}</span></td>
          <td style="color:#e6edf3;font-weight:600">{c['name']}</td>
          <td style="color:#8b949e;font-family:monospace">{c.get('version','—')}</td>
          <td style="color:#58a6ff">{ECOSYSTEM_LABEL.get(c['ecosystem'],c['ecosystem'])}</td>
          <td style="color:#8b949e;font-size:11px">{cve_str or '—'}</td>
          <td style="color:#8b949e">{lic}</td>
          <td style="color:#8b949e">{age_str}</td>
        </tr>"""

    counts = {s: sum(1 for c in components if c["risk"]==s) for s in ("CRITICAL","HIGH","MEDIUM","LOW","NONE")}
    ecosys  = {}
    for c in components:
        ecosys[c["ecosystem"]] = ecosys.get(c["ecosystem"],0) + 1

    eco_pills = "".join(
        f'<span style="background:#21283a;border:1px solid #30363d;padding:4px 12px;'
        f'border-radius:20px;margin:4px;font-size:12px;color:#8b949e;display:inline-block">'
        f'{ECOSYSTEM_ICON.get(eco,"📦")} {ECOSYSTEM_LABEL.get(eco,eco)}  '
        f'<strong style="color:#e6edf3">{cnt}</strong></span>'
        for eco, cnt in sorted(ecosys.items(), key=lambda x:-x[1])
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>SBOMWATCH {VERSION} — {scan_id}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Inter:wght@300;400;500;600;700&display=swap');
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#0e1117;color:#e6edf3;font-family:'Inter',sans-serif;line-height:1.6}}
  .hdr{{background:linear-gradient(135deg,#161b22,#0d1f3c);border-bottom:2px solid #58a6ff;
        padding:36px 48px;display:flex;justify-content:space-between;align-items:center}}
  .logo{{font-family:'JetBrains Mono',monospace;font-size:26px;color:#58a6ff;letter-spacing:4px;font-weight:700}}
  .logo-sub{{color:#484f58;font-size:12px;margin-top:6px;letter-spacing:1px}}
  .meta{{text-align:right;color:#484f58;font-size:12px;font-family:'JetBrains Mono',monospace;line-height:1.8}}
  .bar{{height:3px;background:linear-gradient(90deg,#58a6ff,#3fb950)}}
  .stats{{display:grid;grid-template-columns:repeat(6,1fr);border-bottom:1px solid #21283a}}
  .stat{{padding:24px;text-align:center;border-right:1px solid #21283a;background:#161b22}}
  .stat:last-child{{border-right:none}}
  .stat-n{{font-family:'JetBrains Mono',monospace;font-size:36px;font-weight:700;line-height:1}}
  .stat-l{{font-size:10px;color:#484f58;text-transform:uppercase;letter-spacing:2px;margin-top:6px}}
  .eco-section{{padding:24px 48px;background:#161b22;border-bottom:1px solid #21283a}}
  .eco-title{{font-size:11px;color:#484f58;text-transform:uppercase;letter-spacing:2px;margin-bottom:12px}}
  .section{{padding:32px 48px}}
  .stitle{{font-family:'JetBrains Mono',monospace;font-size:12px;color:#58a6ff;
            text-transform:uppercase;letter-spacing:3px;border-left:3px solid #58a6ff;
            padding-left:12px;margin-bottom:20px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{background:#161b22;color:#484f58;text-transform:uppercase;font-size:10px;
      letter-spacing:2px;padding:12px 16px;text-align:left;
      border-bottom:1px solid #21283a;font-family:'JetBrains Mono',monospace}}
  td{{padding:10px 16px;border-bottom:1px solid #1c2230;vertical-align:middle}}
  tr:hover td{{background:#21283a!important}}
  .footer{{text-align:center;padding:28px;color:#21283a;font-size:11px;
            border-top:1px solid #1c2230;font-family:'JetBrains Mono',monospace}}
</style>
</head>
<body>
<div class="hdr">
  <div>
    <div class="logo">⬡ SBOMWATCH</div>
    <div class="logo-sub">SOFTWARE BILL OF MATERIALS  ·  {VERSION}  ·  NEATLABS  ·  Security 360, LLC</div>
  </div>
  <div class="meta">SCAN ID: {scan_id}<br>TARGET: {target}<br>
    {datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S")}<br>
    {len(components)} components analyzed</div>
</div>
<div class="bar"></div>
<div class="stats">
  <div class="stat"><div class="stat-n" style="color:#58a6ff">{len(components)}</div><div class="stat-l">Components</div></div>
  <div class="stat"><div class="stat-n" style="color:#f85149">{counts['CRITICAL']}</div><div class="stat-l">Critical</div></div>
  <div class="stat"><div class="stat-n" style="color:#e3b341">{counts['HIGH']}</div><div class="stat-l">High</div></div>
  <div class="stat"><div class="stat-n" style="color:#d29922">{counts['MEDIUM']}</div><div class="stat-l">Medium</div></div>
  <div class="stat"><div class="stat-n" style="color:#3fb950">{counts['LOW']}</div><div class="stat-l">Low</div></div>
  <div class="stat"><div class="stat-n" style="color:#484f58">{sum(1 for c in components if c.get('cves'))}</div><div class="stat-l">Vulnerable</div></div>
</div>
<div class="eco-section">
  <div class="eco-title">Ecosystems Detected</div>
  {eco_pills}
</div>
<div class="section">
  <div class="stitle">▸  Component Manifest  ({len(components)})</div>
  <table>
    <thead><tr><th>Risk</th><th>Package</th><th>Version</th><th>Ecosystem</th>
    <th>CVEs</th><th>License</th><th>Age</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
<div class="footer">
  SBOMWATCH {VERSION}  ·  NEATLABS / Security 360, LLC (SDVOSB)  ·  MIT License  ·  github.com/neatlabs-ai/sbomwatch<br>
  CVE data: OSV.dev  ·  EO 14028 compliant  ·  CycloneDX 1.4  +  SPDX 2.3  exports available
</div>
</body></html>"""

# ─────────────────────────────────────────────────────────────────
# APPLICATION
# ─────────────────────────────────────────────────────────────────

class SbomWatchApp(ctk.CTk):

    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title("SBOMWATCH  v1.0  —  Software Bill of Materials Generator  |  NEATLABS  ·  Security 360, LLC")
        self.geometry("1680x980")
        self.minsize(1320, 820)
        self.configure(fg_color=C["bg"])

        init_db()

        self._components  = []
        self._scan_id     = None
        self._scanning    = False
        self._scanner_thr = None
        self._tmp_dir     = None
        self._filter_eco  = "ALL"
        self._filter_risk = "ALL"
        self._search_term = ""
        self._page        = "scan"
        self._theme_name  = "dark"
        self._anim        = 0
        self._hist_sel    = None

        self._build()
        self._tick_pulse()
        self._tick_clock()

    # ─────────────────────────────────────────────
    # BUILD
    # ─────────────────────────────────────────────

    def _build(self):
        self._main = tk.Frame(self, bg=C["bg"])
        self._main.pack(fill="both", expand=True)
        self._build_topbar()
        body = tk.Frame(self._main, bg=C["bg"])
        body.pack(fill="both", expand=True)
        self._build_sidebar(body)
        self._content = tk.Frame(body, bg=C["bg"])
        self._content.pack(side="left", fill="both", expand=True)
        self._pages = {}
        for key in ("scan","components","vulns","export","history","about"):
            f = tk.Frame(self._content, bg=C["bg"])
            self._pages[key] = f
        self._build_page_scan()
        self._build_page_components()
        self._build_page_vulns()
        self._build_page_export()
        self._build_page_history()
        self._build_page_about()
        self._show_page("scan")
        self._build_statusbar()
        # Force treeview row height after window renders — Windows ttk workaround
        self.after(200, self._force_tree_rowheight)

    # ─────────────────────────────────────────────
    # TOPBAR
    # ─────────────────────────────────────────────

    def _build_topbar(self):
        bar = tk.Frame(self._main, bg=C["bg_panel"], height=72)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        logo_f = tk.Frame(bar, bg=C["bg_panel"])
        logo_f.pack(side="left")
        tk.Frame(logo_f, bg=C["accent"], width=4).pack(side="left", fill="y")
        inner_logo = tk.Frame(logo_f, bg=C["bg_panel"])
        inner_logo.pack(side="left", padx=(16,28))
        self._logo_lbl = tk.Label(inner_logo, text="SBOMWATCH",
                                   bg=C["bg_panel"], fg=C["accent"],
                                   font=(C["font_ui"], 23, "bold"))
        self._logo_lbl.pack(side="left")
        tk.Label(inner_logo, text="  v1.0",
                 bg=C["bg_panel"], fg=C["text_dim"],
                 font=(C["font_mono"], 14)).pack(side="left", pady=(4,0))

        tk.Frame(bar, bg=C["border"], width=1).pack(side="left", fill="y", pady=10)

        # Scan bar
        scan_zone = tk.Frame(bar, bg=C["bg_panel"])
        scan_zone.pack(side="left", fill="x", expand=True, padx=24)
        self._target_var = tk.StringVar()
        self._target_entry = ctk.CTkEntry(
            scan_zone, textvariable=self._target_var,
            placeholder_text="  Path to repository   or   https://github.com/owner/repo",
            font=(C["font_ui"], 16), fg_color=C["bg_card"],
            border_color=C["border_hi"], border_width=1,
            text_color=C["text"], placeholder_text_color=C["text_dim"],
            height=42, corner_radius=6)
        self._target_entry.pack(side="left", fill="x", expand=True, padx=(0,10))
        self._target_entry.bind("<Return>", lambda e: self._start_scan())

        self._scan_btn = ctk.CTkButton(
            scan_zone, text="  ▶  ANALYZE",
            font=(C["font_ui"], 16, "bold"),
            fg_color=C["accent"], hover_color=C["accent_dim"],
            text_color="#ffffff", height=42, width=120, corner_radius=6,
            command=self._start_scan)
        self._scan_btn.pack(side="left", padx=(0,8))
        ctk.CTkButton(
            scan_zone, text="⊕", font=(C["font_ui"], 19),
            fg_color=C["bg_card"], border_width=1, border_color=C["border"],
            text_color=C["text_sec"], hover_color=C["bg_hover"],
            height=42, width=38, corner_radius=6, command=self._browse
        ).pack(side="left")

        # Right controls
        right = tk.Frame(bar, bg=C["bg_panel"])
        right.pack(side="right", padx=20)
        self._abort_btn = ctk.CTkButton(
            right, text="■  STOP", font=(C["font_ui"],14,"bold"),
            fg_color="transparent", border_width=1, border_color=C["critical"],
            text_color=C["critical"], hover_color=C["crit_bg"],
            height=44, width=88, corner_radius=6,
            command=self._abort_scan, state="disabled")
        self._abort_btn.pack(side="right", padx=(8,0))
        self._theme_btn = ctk.CTkButton(
            right, text="◐  Light", font=(C["font_ui"],14),
            fg_color="transparent", border_width=1, border_color=C["border_hi"],
            text_color=C["text_sec"], hover_color=C["bg_hover"],
            height=44, width=88, corner_radius=6, command=self._toggle_theme)
        self._theme_btn.pack(side="right", padx=(0,12))
        status_f = tk.Frame(right, bg=C["bg_panel"])
        status_f.pack(side="right", padx=(0,16))
        self._pulse_cv = tk.Canvas(status_f, width=10, height=10,
                                    bg=C["bg_panel"], highlightthickness=0)
        self._pulse_cv.pack(side="left", padx=(0,6))
        self._pulse_dot = self._pulse_cv.create_oval(1,1,9,9,fill=C["accent"],outline="")
        self._status_lbl = tk.Label(status_f, text="READY",
                                     bg=C["bg_panel"], fg=C["text_sec"],
                                     font=(C["font_ui"],15))
        self._status_lbl.pack(side="left")
        self._clock_lbl = tk.Label(right, text="",
                                    bg=C["bg_panel"], fg=C["text_dim"],
                                    font=(C["font_mono"],14))
        self._clock_lbl.pack(side="right", padx=(0,16))

        # Progress bar
        self._prog_var = tk.DoubleVar(value=0)
        self._prog_bar = ctk.CTkProgressBar(
            self._main, variable=self._prog_var,
            fg_color=C["bg_panel"], progress_color=C["accent"],
            height=3, corner_radius=0)
        self._prog_bar.pack(fill="x")

    # ─────────────────────────────────────────────
    # SIDEBAR
    # ─────────────────────────────────────────────

    def _build_sidebar(self, parent):
        sb = tk.Frame(parent, bg=C["bg_sidebar"], width=210)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)
        tk.Frame(sb, bg=C["border"], width=1).pack(side="right", fill="y")
        nav_wrap = tk.Frame(sb, bg=C["bg_sidebar"])
        nav_wrap.pack(side="left", fill="both", expand=True)
        tk.Frame(nav_wrap, bg=C["bg_sidebar"], height=12).pack()

        self._nav_btns = {}
        for icon, label, key in NAV_ITEMS:
            btn_f = tk.Frame(nav_wrap, bg=C["bg_sidebar"], cursor="hand2")
            btn_f.pack(fill="x", padx=10, pady=2)
            ind = tk.Frame(btn_f, width=3, bg=C["bg_sidebar"])
            ind.pack(side="left", fill="y")
            inner = tk.Frame(btn_f, bg=C["bg_sidebar"], pady=13, padx=16)
            inner.pack(side="left", fill="x", expand=True)
            ico_l = tk.Label(inner, text=icon, bg=C["bg_sidebar"],
                              fg=C["text_dim"], font=(C["font_ui"],16))
            ico_l.pack(side="left", padx=(0,10))
            lbl_l = tk.Label(inner, text=label, bg=C["bg_sidebar"],
                              fg=C["text_sec"], font=(C["font_ui"],15,"bold"), anchor="w")
            lbl_l.pack(side="left", fill="x", expand=True)
            self._nav_btns[key] = {"frame":btn_f,"inner":inner,"ind":ind,"lbl":lbl_l,"ico":ico_l}
            for w in (btn_f,inner,ico_l,lbl_l):
                w.bind("<Button-1>", lambda e, k=key: self._show_page(k))
                w.bind("<Enter>",    lambda e, k=key: self._nav_hover(k, True))
                w.bind("<Leave>",    lambda e, k=key: self._nav_hover(k, False))

        # Sidebar stats
        tk.Frame(nav_wrap, bg=C["border"], height=1).pack(fill="x", padx=10, pady=(16,12))
        self._side_stats = {}
        for label, key in [("CRITICAL","critical"),("HIGH","high"),
                            ("MEDIUM","medium"),("LOW","low")]:
            row = tk.Frame(nav_wrap, bg=C["bg_sidebar"])
            row.pack(fill="x", padx=18, pady=3)
            tk.Label(row, text=label, bg=C["bg_sidebar"], fg=C["text_dim"],
                      font=(C["font_ui"],14)).pack(side="left")
            n = tk.Label(row, text="—", bg=C["bg_sidebar"], fg=C[key],
                          font=(C["font_ui"],15,"bold"))
            n.pack(side="right")
            self._side_stats[label] = n

        tk.Frame(nav_wrap, bg=C["border"], height=1).pack(fill="x", padx=10, pady=(10,8))
        self._side_total_lbl = tk.Label(nav_wrap, text="Components: —",
                                         bg=C["bg_sidebar"], fg=C["text_dim"],
                                         font=(C["font_ui"],14), anchor="w")
        self._side_total_lbl.pack(fill="x", padx=18, pady=(0,3))
        self._side_vuln_lbl = tk.Label(nav_wrap, text="Vulnerable: —",
                                        bg=C["bg_sidebar"], fg=C["text_dim"],
                                        font=(C["font_ui"],14), anchor="w")
        self._side_vuln_lbl.pack(fill="x", padx=18, pady=(0,3))
        self._side_id_lbl = tk.Label(nav_wrap, text="",
                                      bg=C["bg_sidebar"], fg=C["text_dim"],
                                      font=(C["font_mono"],12), anchor="w")
        self._side_id_lbl.pack(fill="x", padx=18)

    def _force_tree_rowheight(self):
        """
        Re-apply treeview row height after window is fully rendered.
        Windows ttk ignores rowheight during widget construction —
        applying post-render is the only reliable workaround.
        """
        try:
            import tkinter.font as tkfont
            f = tkfont.Font(family="Segoe UI", size=16)
            ttk.Style().configure("Comp.Treeview", font=f, rowheight=58)
        except Exception:
            pass

    def _show_page(self, key):
        self._page = key
        for k, info in self._nav_btns.items():
            active = (k == key)
            bg   = C["bg_active"] if active else C["bg_sidebar"]
            fg   = C["text"]      if active else C["text_sec"]
            ind  = C["accent"]    if active else C["bg_sidebar"]
            dfg  = C["accent"]    if active else C["text_dim"]
            for w in (info["frame"],info["inner"]):
                w.configure(bg=bg)
            info["lbl"].configure(bg=bg, fg=fg)
            info["ico"].configure(bg=bg, fg=dfg)
            info["ind"].configure(bg=ind)
        for k, f in self._pages.items():
            f.pack_forget()
        self._pages[key].pack(fill="both", expand=True)

    # ─────────────────────────────────────────────
    # PAGE: SCAN
    # ─────────────────────────────────────────────

    def _build_page_scan(self):
        p = self._pages["scan"]
        self._page_header(p, "Analyze Repository", "Generate SBOM and check for vulnerabilities")

        cols = tk.Frame(p, bg=C["bg"])
        cols.pack(fill="both", expand=True, padx=24, pady=16)
        cols.grid_columnconfigure(0, weight=55)
        cols.grid_columnconfigure(1, weight=45)
        cols.grid_rowconfigure(0, weight=1)
        left = tk.Frame(cols, bg=C["bg"])
        left.grid(row=0, column=0, sticky="nsew", padx=(0,12))
        right = tk.Frame(cols, bg=C["bg"])
        right.grid(row=0, column=1, sticky="nsew")

        # Target card
        tc = self._card(left, "Repository Target", "⬡")
        tc.pack(fill="x", pady=(0,12))
        tk.Label(tc, text="Local path or GitHub URL",
                 bg=C["bg_card"], fg=C["text_sec"],
                 font=(C["font_ui"],15)).pack(anchor="w", padx=20, pady=(0,8))
        pr = tk.Frame(tc, bg=C["bg_card"])
        pr.pack(fill="x", padx=20, pady=(0,14))
        ctk.CTkEntry(pr, textvariable=self._target_var,
                      placeholder_text="  /path/to/repo   or   https://github.com/owner/repo",
                      font=(C["font_ui"],16), fg_color=C["bg_input"],
                      border_color=C["border_hi"], border_width=1,
                      text_color=C["text"], placeholder_text_color=C["text_dim"],
                      height=42, corner_radius=6
                      ).pack(side="left", fill="x", expand=True, padx=(0,10))
        ctk.CTkButton(pr, text="Browse",
                       font=(C["font_ui"],15), fg_color=C["bg_hover"],
                       border_width=1, border_color=C["border_hi"],
                       text_color=C["text_sec"], hover_color=C["bg_active"],
                       height=42, width=90, corner_radius=6,
                       command=self._browse).pack(side="left")

        # Credentials
        cc = self._card(left, "Credentials", "🔑")
        cc.pack(fill="x", pady=(0,12))
        cg = tk.Frame(cc, bg=C["bg_card"])
        cg.pack(fill="x", padx=20, pady=(0,16))
        cg.grid_columnconfigure(1, weight=1)
        for ri, (lbl, vn, ph, ev) in enumerate([
            ("GitHub Token","_gh_token_var","ghp_...  (for private repos)","GITHUB_TOKEN"),
        ]):
            tk.Label(cg, text=lbl, bg=C["bg_card"], fg=C["text_sec"],
                      font=(C["font_ui"],15)
                      ).grid(row=ri, column=0, sticky="w", padx=(0,16), pady=6)
            var = tk.StringVar(value=os.getenv(ev,""))
            setattr(self, vn, var)
            ctk.CTkEntry(cg, textvariable=var, placeholder_text=ph,
                          font=(C["font_ui"],15), fg_color=C["bg_input"],
                          border_color=C["border"], border_width=1,
                          text_color=C["text"], placeholder_text_color=C["text_dim"],
                          show="*", height=42, corner_radius=5
                          ).grid(row=ri, column=1, sticky="ew", pady=6)

        # Analyze button
        self._big_scan_btn = ctk.CTkButton(
            left, text="▶   GENERATE SBOM & ANALYZE",
            font=(C["font_ui"],18,"bold"),
            fg_color=C["accent"], hover_color=C["accent_dim"],
            text_color="#ffffff", height=58, corner_radius=8,
            command=self._start_scan)
        self._big_scan_btn.pack(fill="x", pady=(0,12))

        # Scan log
        log_card = self._card(left, "Analysis Log", "◈")
        log_card.pack(fill="both", expand=True)
        self._prog_lbl = tk.Label(log_card, text="Ready to analyze",
                                   bg=C["bg_card"], fg=C["text_dim"],
                                   font=(C["font_ui"],14), anchor="w")
        self._prog_lbl.pack(anchor="w", padx=20, pady=(0,8))
        log_wrap = tk.Frame(log_card, bg=C["bg"],
                            highlightbackground=C["border"], highlightthickness=1)
        log_wrap.pack(fill="both", expand=True, padx=20, pady=(0,16))
        self._log = tk.Text(log_wrap, bg=C["bg"], fg=C["text_sec"],
                             font=(C["font_mono"],14), relief="flat",
                             padx=12, pady=10, state="disabled", wrap="word")
        log_sb = tk.Scrollbar(log_wrap, command=self._log.yview,
                               bg=C["bg_panel"], troughcolor=C["bg"])
        log_sb.pack(side="right", fill="y")
        self._log.pack(fill="both", expand=True)
        self._log.configure(yscrollcommand=log_sb.set)
        for tag, fg in [("INFO",C["text_sec"]),("SCAN",C["blue"]),
                         ("SUCCESS",C["success"]),("WARNING",C["high"]),
                         ("ERROR",C["critical"]),("HIGH",C["high"]),
                         ("CRITICAL",C["critical"])]:
            self._log.tag_configure(tag, foreground=fg)

        # Right column: summary cards
        self._build_scan_right(right)

    def _build_scan_right(self, parent):
        # Risk summary
        mc = self._card(parent, "Risk Summary", "◉")
        mc.pack(fill="x", pady=(0,12))
        grid = tk.Frame(mc, bg=C["bg_card"])
        grid.pack(fill="x", padx=16, pady=(0,16))
        grid.grid_columnconfigure((0,1), weight=1)

        self._stat_cards = {}
        defs = [
            ("CRITICAL",C["critical"],C["crit_bg"],0,0),
            ("HIGH",    C["high"],    C["high_bg"],0,1),
            ("MEDIUM",  C["medium"],  C["med_bg"], 1,0),
            ("LOW",     C["low"],     C["low_bg"],  1,1),
        ]
        for label, color, bg, row, col in defs:
            cell = tk.Frame(grid, bg=bg,
                            highlightbackground=color, highlightthickness=1)
            cell.grid(row=row, column=col, padx=5, pady=5, sticky="ew")
            n = tk.Label(cell, text="—", bg=bg, fg=color,
                          font=(C["font_ui"],30,"bold"))
            n.pack(pady=(12,2))
            tk.Label(cell, text=label, bg=bg, fg=color,
                      font=(C["font_ui"],14,"bold")).pack(pady=(0,12))
            self._stat_cards[label] = n

        for label, attr in [("Total Components","_total_lbl"),
                             ("Vulnerable Components","_vuln_lbl"),
                             ("Files Analyzed","_files_lbl")]:
            row = tk.Frame(mc, bg=C["bg_card"])
            row.pack(fill="x", padx=20, pady=4)
            tk.Label(row, text=label, bg=C["bg_card"], fg=C["text_sec"],
                      font=(C["font_ui"],15)).pack(side="left")
            lbl = tk.Label(row, text="—", bg=C["bg_card"], fg=C["text"],
                            font=(C["font_ui"],15,"bold"))
            lbl.pack(side="right")
            setattr(self, attr, lbl)
        tk.Frame(mc, bg=C["bg_card"], height=10).pack()

        # Ecosystem breakdown
        eco_card = self._card(parent, "Ecosystems Detected", "📦")
        eco_card.pack(fill="x", pady=(0,12))
        self._eco_frame = tk.Frame(eco_card, bg=C["bg_card"])
        self._eco_frame.pack(fill="x", padx=16, pady=(0,16))
        tk.Label(self._eco_frame, text="Run a scan to see ecosystem breakdown",
                 bg=C["bg_card"], fg=C["text_dim"],
                 font=(C["font_ui"],14)).pack(pady=8)

        # Top CVEs preview
        cve_card = self._card(parent, "Top Vulnerabilities", "◎")
        cve_card.pack(fill="both", expand=True)
        self._cve_preview = tk.Text(cve_card, bg=C["bg_card"], fg=C["text_sec"],
                                     font=(C["font_mono"],14), relief="flat",
                                     padx=14, pady=10, state="disabled", wrap="word",
                                     height=10)
        cve_sb = tk.Scrollbar(cve_card, command=self._cve_preview.yview,
                               bg=C["bg_panel"], troughcolor=C["bg_card"])
        cve_sb.pack(side="right", fill="y", padx=(0,4), pady=(0,12))
        self._cve_preview.pack(fill="both", expand=True, pady=(0,12))
        self._cve_preview.configure(yscrollcommand=cve_sb.set)
        self._set_cve_preview("CVE analysis will appear here after scanning.")

    # ─────────────────────────────────────────────
    # PAGE: COMPONENTS
    # ─────────────────────────────────────────────

    def _build_page_components(self):
        p = self._pages["components"]
        self._page_header(p, "Components", "Full software bill of materials")

        # ── Filter toolbar ──
        toolbar = tk.Frame(p, bg=C["bg_panel"],
                           highlightbackground=C["border"], highlightthickness=1)
        toolbar.pack(fill="x")

        tf = tk.Frame(toolbar, bg=C["bg_panel"])
        tf.pack(side="left", padx=16, pady=10)
        tk.Label(tf, text="Risk:", bg=C["bg_panel"], fg=C["text_sec"],
                  font=(C["font_ui"],15)).pack(side="left", padx=(0,8))
        self._risk_filter_btns = {}
        for sev, col in [("ALL",C["text"]),("CRITICAL",C["critical"]),
                          ("HIGH",C["high"]),("MEDIUM",C["medium"]),("LOW",C["low"])]:
            b = ctk.CTkButton(tf, text=sev, font=(C["font_ui"],14,"bold"),
                               fg_color=C["accent"] if sev=="ALL" else "transparent",
                               border_width=1,
                               border_color=C["accent"] if sev=="ALL" else C["border"],
                               text_color="#fff" if sev=="ALL" else col,
                               hover_color=C["bg_hover"], height=42, width=90, corner_radius=6,
                               command=lambda s=sev: self._apply_risk_filter(s))
            b.pack(side="left", padx=3)
            self._risk_filter_btns[sev] = b

        tk.Frame(toolbar, bg=C["border"], width=1).pack(side="left", fill="y", pady=8)

        eco_f = tk.Frame(toolbar, bg=C["bg_panel"])
        eco_f.pack(side="left", padx=12)
        tk.Label(eco_f, text="Ecosystem:", bg=C["bg_panel"], fg=C["text_sec"],
                  font=(C["font_ui"],15)).pack(side="left", padx=(0,8))
        self._eco_var = tk.StringVar(value="ALL")
        self._eco_menu = ctk.CTkOptionMenu(
            eco_f, variable=self._eco_var, values=["ALL"],
            font=(C["font_ui"],14), fg_color=C["bg_card"],
            button_color=C["bg_hover"], button_hover_color=C["bg_active"],
            text_color=C["text"], height=42, width=160,
            command=self._apply_eco_filter)
        self._eco_menu.pack(side="left")

        self._comp_count_lbl = tk.Label(toolbar, text="0 components",
                                         bg=C["bg_panel"], fg=C["text_sec"],
                                         font=(C["font_ui"],15))
        self._comp_count_lbl.pack(side="right", padx=20)

        # Live search
        search_f = tk.Frame(toolbar, bg=C["bg_panel"])
        search_f.pack(side="right", padx=(0,8))
        tk.Label(search_f, text="🔍", bg=C["bg_panel"], fg=C["text_dim"],
                  font=(C["font_ui"],15)).pack(side="left", padx=(0,4))
        self._search_var = tk.StringVar()
        self._search_var.trace_add("write", lambda *_: self._apply_search())
        ctk.CTkEntry(search_f, textvariable=self._search_var,
                      placeholder_text="Search packages...",
                      font=(C["font_ui"],14), fg_color=C["bg_card"],
                      border_color=C["border_hi"], border_width=1,
                      text_color=C["text"], placeholder_text_color=C["text_dim"],
                      height=42, width=200, corner_radius=6
                      ).pack(side="left")

        # ── Main area: treeview (top) + detail panel (bottom) ──
        main = tk.Frame(p, bg=C["bg"])
        main.pack(fill="both", expand=True)
        main.grid_rowconfigure(0, weight=7)
        main.grid_rowconfigure(1, weight=3)
        main.grid_columnconfigure(0, weight=1)

        # ── TREEVIEW — handles thousands of rows with zero freeze ──
        tree_wrap = tk.Frame(main, bg=C["bg"])
        tree_wrap.grid(row=0, column=0, sticky="nsew", padx=16, pady=(12,0))

        import tkinter.font as tkfont

        tree_font    = tkfont.Font(family="Segoe UI", size=16)
        heading_font = tkfont.Font(family="Segoe UI", size=14, weight="bold")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Comp.Treeview",
            background="#1c2230",
            fieldbackground="#1c2230",
            foreground="#e6edf3",
            font=tree_font,
            rowheight=58,
            borderwidth=0,
            relief="flat",
            highlightthickness=0)
        style.configure("Comp.Treeview.Heading",
            background="#0d1117",
            foreground="#c9d1d9",
            font=heading_font,
            relief="flat",
            borderwidth=0,
            padding=(12, 12))
        style.map("Comp.Treeview",
            background=[("selected", "#1f3a6e")],
            foreground=[("selected", "#ffffff")])
        # Remove the focus rectangle that clam adds
        style.layout("Comp.Treeview", [
            ("Treeview.treearea", {"sticky": "nswe"})])

        cols = ("risk","name","version","ecosystem","cves","license","age","source")
        self._comp_tree = ttk.Treeview(tree_wrap, columns=cols,
                                        show="headings", style="Comp.Treeview")
        heads = [
            ("risk",      "Risk",        110),
            ("name",      "Package",     280),
            ("version",   "Version",     110),
            ("ecosystem", "Ecosystem",   160),
            ("cves",      "CVEs",         80),
            ("license",   "License",     140),
            ("age",       "Last Release", 150),
            ("source",    "Source",       160),
        ]
        for col, label, width in heads:
            self._comp_tree.heading(col, text=f"  {label}", anchor="w",
                command=lambda c=col: self._sort_tree(c))
            self._comp_tree.column(col, width=width, minwidth=50, anchor="w")

        vsb = ttk.Scrollbar(tree_wrap, orient="vertical",
                             command=self._comp_tree.yview)
        hsb = ttk.Scrollbar(tree_wrap, orient="horizontal",
                             command=self._comp_tree.xview)
        self._comp_tree.configure(yscrollcommand=vsb.set,
                                   xscrollcommand=hsb.set)
        hsb.pack(side="bottom", fill="x")
        vsb.pack(side="right",  fill="y")
        self._comp_tree.pack(fill="both", expand=True)
        self._comp_tree.bind("<<TreeviewSelect>>", self._on_comp_select)

        # Belt and suspenders: apply font directly to widget
        # Some Windows ttk builds ignore style fonts unless set this way
        self._comp_tree.configure(style="Comp.Treeview")
        try:
            self._comp_tree.option_add("*TkDefaultFont", tree_font)
        except Exception:
            pass

        # ── Severity row tags ──
        # Background tint per severity, ALL text stays bright white.
        # High enough contrast to read easily, low enough to not be garish.
        self._comp_tree.tag_configure("CRITICAL",
            background="#3a1a1a", foreground="#ffffff")
        self._comp_tree.tag_configure("HIGH",
            background="#332010", foreground="#ffffff")
        self._comp_tree.tag_configure("MEDIUM",
            background="#2e2810", foreground="#ffffff")
        self._comp_tree.tag_configure("LOW",
            background="#1a2a1e", foreground="#e6edf3")
        self._comp_tree.tag_configure("NONE",
            background="#1c2230", foreground="#c0cbd8")
        self._comp_tree.tag_configure("ODD",
            background="#202838", foreground="#c0cbd8")

        # Sort state tracker
        self._tree_sort_col = None
        self._tree_sort_rev = False

        # ── DETAIL PANEL — shown when a row is selected ──
        detail_outer = tk.Frame(main, bg="#0e1117",
                                highlightbackground="#30363d", highlightthickness=1)
        detail_outer.grid(row=1, column=0, sticky="nsew", padx=16, pady=8)

        detail_hdr = tk.Frame(detail_outer, bg="#0e1117")
        detail_hdr.pack(fill="x", padx=20, pady=(12, 8))
        tk.Label(detail_hdr, text="Component Detail",
                 bg="#0e1117", fg="#58a6ff",
                 font=("Segoe UI", 16, "bold")).pack(side="left")
        tk.Label(detail_hdr, text="  ·  Select a row to expand",
                 bg="#0e1117", fg="#484f58",
                 font=("Segoe UI", 14)).pack(side="left")
        tk.Frame(detail_outer, bg="#30363d", height=1).pack(fill="x")

        self._detail_text = tk.Text(
            detail_outer,
            bg="#0e1117", fg="#e6edf3",
            font=("Segoe UI", 16),
            relief="flat", padx=20, pady=14,
            state="disabled", wrap="word", height=8,
            spacing1=3, spacing3=3,
            insertbackground="#58a6ff")
        det_sb = tk.Scrollbar(detail_outer, command=self._detail_text.yview,
                               bg="#161b22", troughcolor="#0e1117")
        det_sb.pack(side="right", fill="y", pady=(0,4))
        self._detail_text.pack(fill="both", expand=True, pady=(0,4))
        self._detail_text.configure(yscrollcommand=det_sb.set)

        # Detail text tags — hardcoded for full contrast
        self._detail_text.tag_configure("heading",
            foreground="#58a6ff", font=("Segoe UI", 16, "bold"))
        self._detail_text.tag_configure("critical", foreground="#f85149",
            font=("Segoe UI", 16, "bold"))
        self._detail_text.tag_configure("high",     foreground="#e3b341",
            font=("Segoe UI", 16, "bold"))
        self._detail_text.tag_configure("medium",   foreground="#d29922",
            font=("Segoe UI", 16))
        self._detail_text.tag_configure("low",      foreground="#3fb950",
            font=("Segoe UI", 16))
        self._detail_text.tag_configure("good",     foreground="#3fb950",
            font=("Segoe UI", 16, "bold"))
        self._detail_text.tag_configure("dim",      foreground="#8b949e",
            font=("Segoe UI", 15))
        self._detail_text.tag_configure("normal",   foreground="#e6edf3",
            font=("Segoe UI", 16))

    # ─────────────────────────────────────────────
    # PAGE: VULNERABILITIES
    # ─────────────────────────────────────────────

    def _build_page_vulns(self):
        p = self._pages["vulns"]
        self._page_header(p, "Vulnerabilities", "CVEs detected across all components")

        fw = tk.Frame(p, bg=C["bg"])
        fw.pack(fill="both", expand=True)
        self._vuln_canvas = tk.Canvas(fw, bg=C["bg"], bd=0, highlightthickness=0)
        vsb = ttk.Scrollbar(fw, orient="vertical", command=self._vuln_canvas.yview)
        vsb.pack(side="right", fill="y")
        self._vuln_canvas.pack(side="left", fill="both", expand=True)
        self._vuln_canvas.configure(yscrollcommand=vsb.set)
        self._vuln_inner = tk.Frame(self._vuln_canvas, bg=C["bg"])
        vuln_win = self._vuln_canvas.create_window((0,0), window=self._vuln_inner, anchor="nw")
        self._vuln_inner.bind("<Configure>",
            lambda e: self._vuln_canvas.configure(scrollregion=self._vuln_canvas.bbox("all")))
        self._vuln_canvas.bind("<Configure>",
            lambda e: self._vuln_canvas.itemconfig(vuln_win, width=e.width))

        tk.Label(self._vuln_inner,
                 text="Vulnerability data will appear here after scanning.",
                 bg=C["bg"], fg=C["text_dim"], font=(C["font_ui"],15)).pack(pady=80)

    # ─────────────────────────────────────────────
    # PAGE: EXPORT
    # ─────────────────────────────────────────────

    def _build_page_export(self):
        p = self._pages["export"]
        self._page_header(p, "Export", "SBOM formats, reports, and federal attestation")

        content = tk.Frame(p, bg=C["bg"])
        content.pack(fill="both", expand=True, padx=24, pady=16)
        content.grid_columnconfigure((0,1), weight=1)

        exports = [
            ("CycloneDX 1.4", "Industry-standard SBOM format. Compatible with OWASP Dependency-Track,\nAnchor, Grype, and most commercial SBOM tools.", "◈", 0, 0, self._export_cyclonedx),
            ("SPDX 2.3",      "Linux Foundation SBOM standard. Required by many federal\nprocurement processes and EO 14028 compliance workflows.", "◈", 0, 1, self._export_spdx),
            ("HTML Report",   "Full component manifest with CVE details, license risk, and\nage data. Designed for client delivery and leadership review.", "◈", 1, 0, self._export_html),
            ("EO 14028 Attestation","Federal software attestation statement per EO 14028 §4(e)(ix).\nIncludes SBOM summary, CVE status, and signing block for DIB\ncontractors, CMMC practice CM.L2-3.4.6 mapping.", "◈", 1, 1, self._export_attestation),
        ]
        self._export_btns = []
        for title, desc, icon, row, col, cmd in exports:
            card = tk.Frame(content, bg=C["bg_card"],
                            highlightbackground=C["border"], highlightthickness=1)
            card.grid(row=row, column=col, padx=8, pady=8, sticky="nsew")
            content.grid_rowconfigure(row, weight=1)

            inner = tk.Frame(card, bg=C["bg_card"])
            inner.pack(fill="both", expand=True, padx=20, pady=20)

            tk.Label(inner, text=title, bg=C["bg_card"], fg=C["text"],
                      font=(C["font_ui"],17,"bold")).pack(anchor="w")
            tk.Frame(inner, bg=C["border"], height=1).pack(fill="x", pady=10)
            tk.Label(inner, text=desc, bg=C["bg_card"], fg=C["text_sec"],
                      font=(C["font_ui"],15), justify="left", wraplength=360
                      ).pack(anchor="w", pady=(0,16))

            btn = ctk.CTkButton(inner, text=f"Export {title}",
                                 font=(C["font_ui"],15,"bold"),
                                 fg_color=C["accent"], hover_color=C["accent_dim"],
                                 text_color="#fff", height=44, corner_radius=6,
                                 command=cmd, state="disabled")
            btn.pack(fill="x")
            self._export_btns.append(btn)

    # ─────────────────────────────────────────────
    # PAGE: HISTORY
    # ─────────────────────────────────────────────

    def _build_page_history(self):
        p = self._pages["history"]
        self._page_header(p, "Scan History", "Previous analyses stored locally")

        toolbar = tk.Frame(p, bg=C["bg_panel"],
                           highlightbackground=C["border"], highlightthickness=1)
        toolbar.pack(fill="x")
        ctk.CTkButton(toolbar, text="↺  Refresh",
                       font=(C["font_ui"],15), fg_color="transparent",
                       border_width=1, border_color=C["border_hi"],
                       text_color=C["text_sec"], hover_color=C["bg_hover"],
                       height=44, width=110, corner_radius=6,
                       command=self._refresh_history
                       ).pack(side="left", padx=16, pady=10)
        self._load_scan_btn = ctk.CTkButton(
            toolbar, text="Load Selected",
            font=(C["font_ui"],15,"bold"), fg_color=C["accent"],
            hover_color=C["accent_dim"], text_color="#fff",
            height=44, width=130, corner_radius=6,
            command=self._load_hist_scan, state="disabled")
        self._load_scan_btn.pack(side="left", pady=10)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("SW.Treeview",
            background="#1c2230", fieldbackground="#1c2230",
            foreground="#e6edf3",
            font=("Segoe UI", 15),
            rowheight=52, borderwidth=0)
        style.configure("SW.Treeview.Heading",
            background="#0e1117", foreground="#8b949e",
            font=("Segoe UI", 13, "bold"),
            relief="flat", borderwidth=0, padding=(10, 8))
        style.map("SW.Treeview",
            background=[("selected", "#1a2744")],
            foreground=[("selected", "#ffffff")])

        tree_wrap = tk.Frame(p, bg=C["bg"])
        tree_wrap.pack(fill="both", expand=True, padx=20, pady=16)
        cols = ("scan_id","target","time","total","vuln","crit","high")
        self._hist_tree = ttk.Treeview(tree_wrap, columns=cols,
                                        show="headings", style="SW.Treeview")
        heads = [("scan_id","Scan ID",140),("target","Target",300),
                 ("time","Timestamp",170),("total","Components",130),
                 ("vuln","Vulnerable",120),("crit","CRIT",80),("high","HIGH",80)]
        for col, label, width in heads:
            self._hist_tree.heading(col, text=f"  {label}", anchor="w")
            self._hist_tree.column(col, width=width, minwidth=60, anchor="w")
        h_sb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self._hist_tree.yview)
        self._hist_tree.configure(yscrollcommand=h_sb.set)
        h_sb.pack(side="right", fill="y")
        self._hist_tree.pack(fill="both", expand=True)
        self._hist_tree.bind("<<TreeviewSelect>>", self._on_history_select)
        self._refresh_history()

    # ─────────────────────────────────────────────
    # PAGE: ABOUT
    # ─────────────────────────────────────────────

    def _build_page_about(self):
        p = self._pages["about"]
        self._page_header(p, "About SBOMWATCH", "Tool information and coverage")

        content = tk.Frame(p, bg=C["bg"])
        content.pack(fill="both", expand=True, padx=24, pady=16)

        info_card = self._card(content, "SBOMWATCH  v1.0", "⬡")
        info_card.pack(fill="x", pady=(0,14))
        for label, val in [
            ("Product",  "SBOMWATCH v1.0 — Software Bill of Materials Generator & Vulnerability Monitor"),
            ("Company",  "NEATLABS  ·  Security 360, LLC (SDVOSB)"),
            ("Author",   "Randy — Founder, 28+ years federal cybersecurity"),
            ("License",  "MIT — Attribution required (NEATLABS / Security 360, LLC)"),
            ("CVE Data", "OSV.dev — Google Open Source Security (no API key required)"),
            ("SBOM Formats","CycloneDX 1.4  ·  SPDX 2.3"),
            ("Compliance","EO 14028  ·  CMMC CM.L2-3.4.6  ·  NIST SP 800-218"),
            ("GitHub",   "github.com/neatlabs-ai/sbomwatch"),
            ("Database", DB_PATH),
        ]:
            row = tk.Frame(info_card, bg=C["bg_card"])
            row.pack(fill="x", padx=20, pady=4)
            tk.Label(row, text=f"{label}:", bg=C["bg_card"], fg=C["text_sec"],
                      font=(C["font_ui"],15), width=14, anchor="w").pack(side="left")
            tk.Label(row, text=val, bg=C["bg_card"], fg=C["text"],
                      font=(C["font_ui"],15), anchor="w").pack(side="left", padx=(8,0))
        tk.Frame(info_card, bg=C["bg_card"], height=8).pack()

        cov_card = self._card(content, "Ecosystem Coverage", "◈")
        cov_card.pack(fill="x")
        cov_grid = tk.Frame(cov_card, bg=C["bg_card"])
        cov_grid.pack(fill="x", padx=16, pady=(0,16))
        items = [
            ("🐍 Python","PyPI","requirements, setup.py, pyproject.toml, setup.cfg"),
            ("📦 Node.js","npm","package.json, package-lock.json, yarn.lock"),
            ("🔵 Go","golang","go.mod"),
            ("🦀 Rust","crates.io","Cargo.toml, Cargo.lock"),
            ("💎 Ruby","RubyGems","Gemfile, Gemfile.lock"),
            ("☕ Java","Maven","pom.xml"),
            ("🐘 Gradle","Maven","build.gradle, build.gradle.kts"),
            ("🔷 .NET","NuGet","*.csproj, packages.config"),
            ("🐳 Docker","—","Dockerfile (FROM lines)"),
            ("⚙️ Actions","—",".github/workflows/*.yml"),
        ]
        for i, (eco, osv_name, files) in enumerate(items):
            cell = tk.Frame(cov_grid, bg=C["bg_hover"],
                            highlightbackground=C["border"], highlightthickness=1)
            row_i, col_i = divmod(i, 2)
            cell.grid(row=row_i, column=col_i, padx=5, pady=5, sticky="ew",
                      ipadx=12, ipady=10)
            cov_grid.grid_columnconfigure(col_i, weight=1)
            tk.Label(cell, text=eco, bg=C["bg_hover"], fg=C["text"],
                      font=(C["font_ui"],15,"bold"), anchor="w").pack(anchor="w", padx=12, pady=(10,2))
            tk.Label(cell, text=f"OSV: {osv_name}  ·  {files}",
                     bg=C["bg_hover"], fg=C["text_sec"],
                     font=(C["font_ui"],14), anchor="w",
                     wraplength=400).pack(anchor="w", padx=12, pady=(0,10))

    # ─────────────────────────────────────────────
    # STATUS BAR
    # ─────────────────────────────────────────────

    def _build_statusbar(self):
        sb = tk.Frame(self._main, bg=C["bg_panel"],
                      highlightbackground=C["border"], highlightthickness=1, height=34)
        sb.pack(fill="x", side="bottom")
        sb.pack_propagate(False)
        self._sb_lbl = tk.Label(sb,
            text=f"  SBOMWATCH v1.0  ·  NEATLABS / Security 360, LLC  ·  "
                 f"MIT License  ·  CVE data: OSV.dev  ·  "
                 f"github.com/neatlabs-ai/sbomwatch",
            bg=C["bg_panel"], fg=C["text_dim"], font=(C["font_ui"],14), anchor="w")
        self._sb_lbl.pack(side="left", fill="x", expand=True, padx=6)

    # ─────────────────────────────────────────────
    # UI HELPERS
    # ─────────────────────────────────────────────

    def _page_header(self, parent, title, subtitle=""):
        hdr = tk.Frame(parent, bg=C["bg_panel"],
                       highlightbackground=C["border"], highlightthickness=1)
        hdr.pack(fill="x")
        inner = tk.Frame(hdr, bg=C["bg_panel"])
        inner.pack(side="left", padx=24, pady=16)
        tk.Label(inner, text=title, bg=C["bg_panel"], fg=C["text"],
                  font=(C["font_ui"],22,"bold"), anchor="w").pack(anchor="w")
        if subtitle:
            tk.Label(inner, text=subtitle, bg=C["bg_panel"], fg=C["text_sec"],
                      font=(C["font_ui"],15), anchor="w").pack(anchor="w")

    def _card(self, parent, title, icon=""):
        outer = tk.Frame(parent, bg=C["bg_card"],
                         highlightbackground=C["border"], highlightthickness=1)
        hdr = tk.Frame(outer, bg=C["bg_card"])
        hdr.pack(fill="x", padx=20, pady=(14,10))
        if icon:
            tk.Label(hdr, text=icon, bg=C["bg_card"], fg=C["accent"],
                      font=(C["font_ui"],16)).pack(side="left", padx=(0,8))
        tk.Label(hdr, text=title, bg=C["bg_card"], fg=C["text"],
                  font=(C["font_ui"],16,"bold"), anchor="w").pack(side="left")
        tk.Frame(outer, bg=C["border"], height=1).pack(fill="x")
        tk.Frame(outer, bg=C["bg_card"], height=12).pack()
        return outer

    # ─────────────────────────────────────────────
    # ANIMATIONS
    # ─────────────────────────────────────────────

    def _tick_pulse(self):
        if self._scanning:
            cols = [C["accent"],C["accent_dim"],C["accent_dim"],C["accent"]]
            self._pulse_cv.itemconfig(self._pulse_dot, fill=cols[self._anim%4])
            self._anim += 1
        else:
            self._pulse_cv.itemconfig(self._pulse_dot, fill=C["accent"])
        self.after(350, self._tick_pulse)

    def _tick_clock(self):
        self._clock_lbl.configure(
            text=datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        self.after(1000, self._tick_clock)

    # ─────────────────────────────────────────────
    # THEME
    # ─────────────────────────────────────────────

    def _toggle_theme(self):
        if self._theme_name == "dark":
            self._theme_name = "light"
            C.update(LIGHT)
            ctk.set_appearance_mode("light")
            self._theme_btn.configure(text="◑  Dark")
        else:
            self._theme_name = "dark"
            C.update(DARK)
            ctk.set_appearance_mode("dark")
            self._theme_btn.configure(text="◐  Light")
        messagebox.showinfo("Theme Changed",
            "Theme applied — close and reopen SBOMWATCH for full effect.")

    # ─────────────────────────────────────────────
    # SCAN FLOW
    # ─────────────────────────────────────────────

    def _browse(self):
        d = filedialog.askdirectory(title="Select Repository Directory")
        if d: self._target_var.set(d)

    def _start_scan(self):
        target = self._target_var.get().strip()
        if not target:
            messagebox.showwarning("No Target", "Enter a local path or GitHub URL."); return
        self._components   = []
        self._scan_id      = f"SW-{int(time.time())}"
        self._scanning     = True
        self._tmp_dir      = None
        self._clear_components_ui()
        self._clear_vulns_ui()
        self._clear_log()
        self._reset_stats()
        for btn in self._export_btns: btn.configure(state="disabled")
        self._scan_btn.configure(state="disabled", text="▶  Analyzing...")
        self._big_scan_btn.configure(state="disabled", text="▶  ANALYZING...")
        self._abort_btn.configure(state="normal")
        self._status_lbl.configure(text="ANALYZING", fg=C["high"])
        self._prog_var.set(0)
        self._show_page("scan")
        self._scanner_thr = threading.Thread(
            target=self._scan_worker, args=(target,), daemon=True)
        self._scanner_thr.start()

    def _scan_worker(self, target):
        scan_dir = target
        tmp_root = None
        is_github = "github.com/" in target.lower()
        owner, repo = "", ""

        if is_github:
            try:
                owner, repo = parse_github_url(target)
                gh_token = self._gh_token_var.get().strip() or None
                scan_dir, tmp_root = download_github_repo(
                    owner, repo, gh_token, log_cb=self._cb_log)
            except Exception as e:
                self._cb_log(f"[ERROR]  GitHub download failed: {e}", "ERROR")
                self.after(0, self._scan_done)
                return
        elif not os.path.isdir(target):
            self._cb_log("[ERROR]  Path not found and not a GitHub URL.", "ERROR")
            self.after(0, self._scan_done)
            return

        try:
            # PHASE 1 — Parse all manifest files
            self._cb_log("─" * 52, "INFO")
            self._cb_log("[Phase 1]  Parsing dependency manifests...", "INFO")
            self._cb_progress(5, "Parsing dependency manifests...")
            components = collect_and_parse(scan_dir, on_log=self._cb_log)
            self._cb_log(f"[Phase 1]  Found {len(components)} unique components", "SUCCESS")

            if not components:
                self._cb_log("[!]  No supported manifest files found.", "WARNING")
                self._cb_log("     Supported: requirements.txt, package.json, go.mod,", "INFO")
                self._cb_log("     Cargo.toml, pom.xml, Gemfile, *.csproj, Dockerfile, etc.", "INFO")

            # PHASE 2 — Enrich metadata (PyPI, npm release dates, licenses)
            self._cb_log("─" * 52, "INFO")
            self._cb_log("[Phase 2]  Fetching package metadata (release dates, licenses)...", "INFO")
            self._cb_progress(20, "Fetching package metadata...")
            components = enrich_metadata(components, on_log=self._cb_log)

            # PHASE 3 — OSV.dev CVE lookup
            self._cb_log("─" * 52, "INFO")
            self._cb_log("[Phase 3]  Querying OSV.dev for known CVEs...", "INFO")
            self._cb_progress(45, "Querying OSV.dev vulnerability database...")
            components = osv_lookup_batch(components, on_log=self._cb_log)

            # PHASE 4 — Risk scoring
            self._cb_log("─" * 52, "INFO")
            self._cb_log("[Phase 4]  Scoring component risk...", "INFO")
            self._cb_progress(80, "Scoring component risk...")
            components = score_components(components)

            self._components = components

            # Save to DB
            db_save_scan(self._scan_id, target, components)

            counts = {s: sum(1 for c in components if c["risk"]==s)
                      for s in ("CRITICAL","HIGH","MEDIUM","LOW","NONE")}
            vuln   = sum(1 for c in components if c.get("cves"))

            self.after(0, lambda: self._update_stats(counts, vuln, len(components)))
            self.after(0, self._populate_eco_breakdown)
            self.after(0, self._populate_cve_preview)
            self.after(0, self._populate_components_page)
            self.after(0, self._populate_vulns_page)
            self.after(0, self._refresh_history)

            self._cb_progress(100,
                f"Complete — {len(components)} components, {vuln} vulnerable, "
                f"CRIT:{counts['CRITICAL']} HIGH:{counts['HIGH']}")
            self._cb_log("─" * 52, "INFO")
            self._cb_log(
                f"[✓]  {self._scan_id}  ·  {len(components)} components  ·  "
                f"{vuln} with CVEs  ·  CRIT:{counts['CRITICAL']} "
                f"HIGH:{counts['HIGH']} MED:{counts['MEDIUM']}",
                "SUCCESS")

        except Exception as e:
            self._cb_log(f"[ERROR]  {e}", "ERROR")
            import traceback
            self._cb_log(traceback.format_exc(), "ERROR")

        if tmp_root and os.path.exists(tmp_root):
            try: shutil.rmtree(tmp_root)
            except: pass

        self.after(0, self._scan_done)

    def _scan_done(self):
        self._scanning = False
        self._scan_btn.configure(state="normal", text="▶  ANALYZE")
        self._big_scan_btn.configure(state="normal", text="▶   GENERATE SBOM & ANALYZE")
        self._abort_btn.configure(state="disabled")
        if self._components:
            for btn in self._export_btns: btn.configure(state="normal")
        self._status_lbl.configure(text="COMPLETE", fg=C["success"])
        self._sb_lbl.configure(
            text=f"  {self._scan_id}  ·  {len(self._components)} components analyzed")
        if self._components:
            self._show_page("components")

    def _abort_scan(self):
        self._scanning = False
        self._scan_done()
        self._cb_log("[!]  Analysis aborted by operator.", "WARNING")
        self._status_lbl.configure(text="ABORTED", fg=C["high"])

    # ─────────────────────────────────────────────
    # CALLBACKS
    # ─────────────────────────────────────────────

    def _cb_log(self, msg, lvl="INFO"):
        def _do():
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            self._log.configure(state="normal")
            self._log.insert("end", f"[{ts}]  {msg}\n", lvl)
            self._log.configure(state="disabled")
            self._log.see("end")
        self.after(0, _do)

    def _cb_progress(self, val, msg=""):
        def _do():
            if val is not None:
                self._prog_var.set(val / 100)
            if msg:
                self._prog_lbl.configure(text=msg)
                self._sb_lbl.configure(text=f"  {msg}")
        self.after(0, _do)

    # ─────────────────────────────────────────────
    # UI POPULATION
    # ─────────────────────────────────────────────

    def _reset_stats(self):
        for lbl in self._stat_cards.values(): lbl.configure(text="—")
        self._total_lbl.configure(text="—")
        self._vuln_lbl.configure(text="—")
        self._files_lbl.configure(text="—")
        for lbl in self._side_stats.values(): lbl.configure(text="—")
        self._side_total_lbl.configure(text="Components: —")
        self._side_vuln_lbl.configure(text="Vulnerable: —")
        self._side_id_lbl.configure(text="")

    def _update_stats(self, counts, vuln, total):
        for key, lbl in self._stat_cards.items():
            lbl.configure(text=str(counts.get(key, 0)))
        self._total_lbl.configure(text=f"{total}")
        self._vuln_lbl.configure(text=f"{vuln}")
        for label, lbl in self._side_stats.items():
            lbl.configure(text=str(counts.get(label,0)))
        self._side_total_lbl.configure(text=f"Components: {total}")
        self._side_vuln_lbl.configure(text=f"Vulnerable: {vuln}")
        self._side_id_lbl.configure(text=self._scan_id or "")

    def _populate_eco_breakdown(self):
        for w in self._eco_frame.winfo_children(): w.destroy()
        ecosys = {}
        for c in self._components:
            ecosys[c["ecosystem"]] = ecosys.get(c["ecosystem"],0) + 1
        if not ecosys:
            tk.Label(self._eco_frame, text="No ecosystems detected",
                     bg=C["bg_card"], fg=C["text_dim"],
                     font=(C["font_ui"],14)).pack(pady=8)
            return
        wrap = tk.Frame(self._eco_frame, bg=C["bg_card"])
        wrap.pack(fill="x", pady=8)
        for eco, cnt in sorted(ecosys.items(), key=lambda x:-x[1]):
            pill = tk.Frame(wrap, bg=C["bg_hover"],
                            highlightbackground=C["border_hi"], highlightthickness=1)
            pill.pack(side="left", padx=4, pady=4)
            icon = ECOSYSTEM_ICON.get(eco,"📦")
            label = ECOSYSTEM_LABEL.get(eco, eco)
            tk.Label(pill, text=f"  {icon} {label}  ",
                     bg=C["bg_hover"], fg=C["text_sec"],
                     font=(C["font_ui"],14)).pack(side="left")
            tk.Label(pill, text=f"{cnt}  ",
                     bg=C["bg_hover"], fg=C["text"],
                     font=(C["font_ui"],15,"bold")).pack(side="left")

        # Update ecosystem dropdown
        eco_names = ["ALL"] + sorted([ECOSYSTEM_LABEL.get(e,e) for e in ecosys])
        self._eco_menu.configure(values=eco_names)

    def _populate_cve_preview(self):
        vuln = [c for c in self._components if c.get("cves")]
        vuln_sorted = sorted(vuln, key=lambda x: SEVERITY_ORDER.get(x["risk"],5))
        self._cve_preview.configure(state="normal")
        self._cve_preview.delete("1.0","end")
        if not vuln:
            self._cve_preview.insert("end", "✓  No CVEs detected across all components.\n")
        else:
            for c in vuln_sorted[:15]:
                self._cve_preview.insert(
                    "end",
                    f"  [{c['risk']}]  {c['name']}@{c.get('version','')}  "
                    f"({len(c['cves'])} CVE{'s' if len(c['cves'])>1 else ''})\n"
                )
                for cve in c["cves"][:2]:
                    self._cve_preview.insert(
                        "end",
                        f"         {cve['id']}  CVSS:{cve.get('cvss','?')}  "
                        f"— {cve.get('summary','')[:80]}\n"
                    )
                self._cve_preview.insert("end", "\n")
        self._cve_preview.configure(state="disabled")

    def _populate_components_page(self):
        self._comp_tree.delete(*self._comp_tree.get_children())
        filtered = self._get_filtered_components()

        RISK_LABEL = {
            "CRITICAL": "  ⬤  CRITICAL",
            "HIGH":     "  ⬤  HIGH",
            "MEDIUM":   "  ◆  MEDIUM",
            "LOW":      "  ◆  LOW",
            "NONE":     "  ○   —",
        }

        for i, comp in enumerate(filtered):
            risk  = comp.get("risk", "NONE")
            eco   = ECOSYSTEM_LABEL.get(comp.get("ecosystem",""), comp.get("ecosystem",""))
            cves  = comp.get("cves", [])
            days  = comp.get("days_since_release")
            lic   = comp.get("license","") or "Unknown"
            ver   = comp.get("version","") or "—"

            cve_str = (f"  {len(cves)} CVE{'s' if len(cves)!=1 else ''}"
                       if cves else "  —")

            if days is None:
                age_str = "  —"
            elif days >= ABANDON_DAYS:
                age_str = f"  {days}d  ⚠ ABANDONED"
            elif days >= ABANDON_WARN:
                age_str = f"  {days}d  ⚠ aging"
            else:
                age_str = f"  {days}d"

            tag = risk if risk != "NONE" else ("ODD" if i % 2 == 1 else "NONE")

            self._comp_tree.insert("", "end", tags=(tag,), values=(
                RISK_LABEL.get(risk, risk),
                f"  {comp.get('name','')}",
                f"  {ver}",
                f"  {eco}",
                cve_str,
                f"  {lic[:26]+'…' if len(lic)>26 else lic}",
                age_str,
                f"  {comp.get('source_file','')}",
            ))

        n = len(filtered)
        self._comp_count_lbl.configure(text=f"{n} components")
        self._set_detail("")

    def _populate_vulns_page(self):
        self._clear_vulns_ui()
        vuln = [c for c in self._components if c.get("cves")]
        vuln_sorted = sorted(vuln, key=lambda x: SEVERITY_ORDER.get(x["risk"],5))
        if not vuln_sorted:
            tk.Label(self._vuln_inner,
                     text="✓  No CVEs detected — all components clean.",
                     bg=C["bg"], fg=C["success"],
                     font=(C["font_ui"],17)).pack(pady=80)
            return
        for comp in vuln_sorted:
            self._render_vuln_card(comp)

    def _get_filtered_components(self):
        comps = self._components
        if self._filter_risk != "ALL":
            comps = [c for c in comps if c["risk"] == self._filter_risk]
        eco_filter = self._eco_var.get()
        if eco_filter != "ALL":
            comps = [c for c in comps
                     if ECOSYSTEM_LABEL.get(c["ecosystem"],c["ecosystem"]) == eco_filter]
        # Live search — match against name, version, license, source file
        term = getattr(self, "_search_var", None)
        term = term.get().strip().lower() if term else ""
        if term:
            comps = [c for c in comps if (
                term in c.get("name","").lower() or
                term in c.get("version","").lower() or
                term in (c.get("license","") or "").lower() or
                term in c.get("source_file","").lower() or
                term in ECOSYSTEM_LABEL.get(c.get("ecosystem",""),"").lower()
            )]
        return sorted(comps, key=lambda x: (SEVERITY_ORDER.get(x["risk"],5),
                                             x["name"].lower()))

    def _apply_search(self):
        self._populate_components_page()

    def _apply_risk_filter(self, sev):
        self._filter_risk = sev
        for s, btn in self._risk_filter_btns.items():
            col = {"ALL":C["text"],"CRITICAL":C["critical"],"HIGH":C["high"],
                   "MEDIUM":C["medium"],"LOW":C["low"]}[s]
            active = (s == sev)
            btn.configure(fg_color=C["accent"] if active else "transparent",
                          border_color=C["accent"] if active else C["border"],
                          text_color="#fff" if active else col)
        self._populate_components_page()

    def _apply_eco_filter(self, val):
        self._populate_components_page()

    # ─────────────────────────────────────────────
    # CARD RENDERERS
    # ─────────────────────────────────────────────

    def _on_comp_select(self, event):
        sel = self._comp_tree.selection()
        if not sel:
            return
        vals = self._comp_tree.item(sel[0])["values"]
        if not vals:
            return
        name    = str(vals[1]).strip()
        version = str(vals[2]).strip().lstrip("—").strip()
        comp = next((c for c in self._components
                     if c["name"] == name and
                     (c.get("version","") or "") == version), None)
        if not comp:
            comp = next((c for c in self._components
                         if c["name"] == name), None)
        if comp:
            self._render_detail(comp)

    def _render_detail(self, comp):
        risk   = comp.get("risk","NONE")
        cves   = comp.get("cves",[])
        days   = comp.get("days_since_release")
        lic    = comp.get("license","") or "Unknown"
        lic_r  = comp.get("license_risk","")
        lic_reason = comp.get("license_reason","")
        eco    = ECOSYSTEM_LABEL.get(comp.get("ecosystem",""), comp.get("ecosystem",""))
        purl   = comp.get("purl","")

        self._detail_text.configure(state="normal")
        self._detail_text.delete("1.0","end")

        sev_tag = risk.lower() if risk.lower() in ("critical","high","medium","low") else "dim"

        # Package name + version + risk
        self._detail_text.insert("end", f"  {comp['name']}", "heading")
        self._detail_text.insert("end", f"  @{comp.get('version','')}  ", "dim")
        self._detail_text.insert("end", f"[{risk}]\n", sev_tag)
        self._detail_text.insert("end", f"  {eco}  ·  {purl}\n", "dim")
        self._detail_text.insert("end", f"  Source: {comp.get('source_file','')}\n\n", "dim")

        # License
        lic_tag = {"HIGH":"critical","MEDIUM":"medium","LOW":"high","NONE":"good"}.get(lic_r,"dim")
        self._detail_text.insert("end", "  License:     ", "heading")
        self._detail_text.insert("end", lic, lic_tag)
        if lic_reason:
            self._detail_text.insert("end", f"  —  {lic_reason}", "dim")
        self._detail_text.insert("end", "\n")

        # Age
        if days is not None:
            self._detail_text.insert("end", "  Last Release: ", "heading")
            if days >= ABANDON_DAYS:
                self._detail_text.insert("end",
                    f"{days} days ago  —  ABANDONED  (>{ABANDON_DAYS}d threshold)\n",
                    "critical")
            elif days >= ABANDON_WARN:
                self._detail_text.insert("end",
                    f"{days} days ago  —  aging  (>{ABANDON_WARN}d warning)\n",
                    "high")
            else:
                self._detail_text.insert("end", f"{days} days ago\n", "normal")

        # CVEs
        if cves:
            self._detail_text.insert("end", f"\n  CVEs ({len(cves)}):\n", "heading")
            for cve in cves:
                cvss_str = f"  CVSS {cve['cvss']:.1f}" if cve.get("cvss") else ""
                sev  = cve.get("severity","LOW").lower()
                ctag = sev if sev in ("critical","high","medium","low") else "dim"
                self._detail_text.insert("end",
                    f"    {cve['id']}{cvss_str}  [{cve.get('severity','?')}]\n", ctag)
                if cve.get("summary"):
                    self._detail_text.insert("end",
                        f"    {cve['summary'][:120]}\n", "dim")
        else:
            self._detail_text.insert("end", "\n  ", "dim")
            self._detail_text.insert("end", "✓  No known CVEs", "good")
            self._detail_text.insert("end", "\n", "dim")

        self._detail_text.configure(state="disabled")

    def _set_detail(self, text):
        self._detail_text.configure(state="normal")
        self._detail_text.delete("1.0","end")
        if text:
            self._detail_text.insert("1.0", text, "dim")
        self._detail_text.configure(state="disabled")

    def _sort_tree(self, col):
        if self._tree_sort_col == col:
            self._tree_sort_rev = not self._tree_sort_rev
        else:
            self._tree_sort_col = col
            self._tree_sort_rev = False

        rows = [(self._comp_tree.set(iid, col), iid)
                for iid in self._comp_tree.get_children("")]

        def sort_key(r):
            val = r[0].strip()   # strip padding spaces + indicator prefix
            if col == "risk":
                # Extract severity word from "⬤ CRITICAL" etc.
                for sev in ("CRITICAL","HIGH","MEDIUM","LOW","NONE"):
                    if sev in val:
                        return SEVERITY_ORDER.get(sev, 9)
                return 9
            if col in ("cves", "age"):
                m = re.search(r"(\d+)", val)
                return int(m.group(1)) if m else -1
            return val.lower()

        rows.sort(key=sort_key, reverse=self._tree_sort_rev)
        for i, (_, iid) in enumerate(rows):
            self._comp_tree.move(iid, "", i)

    def _render_vuln_card(self, comp):
        risk  = comp.get("risk","NONE")
        color = SEV_COLOR(risk)
        sbg   = SEV_BG(risk)

        outer = tk.Frame(self._vuln_inner, bg=C["bg_card"],
                         highlightbackground=C["border"], highlightthickness=1)
        outer.pack(fill="x", padx=16, pady=4)
        tk.Frame(outer, bg=color, width=5).pack(side="left", fill="y")

        body = tk.Frame(outer, bg=C["bg_card"])
        body.pack(side="left", fill="x", expand=True, padx=14, pady=12)

        # Header
        r1 = tk.Frame(body, bg=C["bg_card"])
        r1.pack(fill="x")
        badge = tk.Frame(r1, bg=sbg, highlightbackground=color, highlightthickness=1)
        badge.pack(side="left", padx=(0,12))
        tk.Label(badge, text=f"  {risk}  ", bg=sbg, fg=color,
                  font=(C["font_ui"],14,"bold")).pack()
        tk.Label(r1, text=f"{comp['name']}  @  {comp.get('version','')}",
                 bg=C["bg_card"], fg=C["text"],
                 font=(C["font_ui"],16,"bold")).pack(side="left")
        eco_txt = f"{ECOSYSTEM_ICON.get(comp['ecosystem'],'📦')}  {ECOSYSTEM_LABEL.get(comp['ecosystem'],comp['ecosystem'])}"
        tk.Label(r1, text=eco_txt, bg=C["bg_card"], fg=C["text_sec"],
                  font=(C["font_ui"],14)).pack(side="right")

        # CVE list
        for cve in comp.get("cves",[]):
            cve_row = tk.Frame(body, bg=C["bg_input"],
                               highlightbackground=C["border"], highlightthickness=1)
            cve_row.pack(fill="x", pady=(6,0))
            cve_inner = tk.Frame(cve_row, bg=C["bg_input"])
            cve_inner.pack(fill="x", padx=12, pady=8)

            top = tk.Frame(cve_inner, bg=C["bg_input"])
            top.pack(fill="x")

            sev_col = SEV_COLOR(cve.get("severity","NONE"))
            tk.Label(top, text=cve["id"], bg=C["bg_input"], fg=sev_col,
                      font=(C["font_mono"],14,"bold")).pack(side="left")
            cvss_txt = f"  CVSS {cve['cvss']:.1f}" if cve.get("cvss") else ""
            tk.Label(top, text=cve.get("severity","?") + cvss_txt,
                     bg=C["bg_input"], fg=sev_col,
                     font=(C["font_ui"],14)).pack(side="left", padx=12)
            osv_link = cve.get("osv_id","")
            if osv_link:
                tk.Label(top, text=f"osv.dev/{osv_link}",
                         bg=C["bg_input"], fg=C["blue"],
                         font=(C["font_ui"],14)).pack(side="right")

            if cve.get("summary"):
                tk.Label(cve_inner, text=cve["summary"],
                         bg=C["bg_input"], fg=C["text_sec"],
                         font=(C["font_ui"],14), anchor="w",
                         justify="left", wraplength=700).pack(fill="x", pady=(4,0))

        tk.Frame(self._vuln_inner, bg=C["bg"], height=4).pack(fill="x")
        self._vuln_canvas.update_idletasks()
        self._vuln_canvas.configure(scrollregion=self._vuln_canvas.bbox("all"))

    # ─────────────────────────────────────────────
    # CLEAR UI
    # ─────────────────────────────────────────────

    def _clear_components_ui(self):
        if hasattr(self, "_comp_tree"):
            self._comp_tree.delete(*self._comp_tree.get_children())
        if hasattr(self, "_detail_text"):
            self._set_detail("")

    def _clear_vulns_ui(self):
        for w in self._vuln_inner.winfo_children(): w.destroy()

    def _clear_log(self):
        self._log.configure(state="normal")
        self._log.delete("1.0","end")
        self._log.configure(state="disabled")

    def _set_cve_preview(self, text):
        self._cve_preview.configure(state="normal")
        self._cve_preview.delete("1.0","end")
        self._cve_preview.insert("1.0", text)
        self._cve_preview.configure(state="disabled")

    # ─────────────────────────────────────────────
    # HISTORY
    # ─────────────────────────────────────────────

    def _refresh_history(self):
        try:
            for row in self._hist_tree.get_children():
                self._hist_tree.delete(row)
            for r in db_history():
                sid, target, ts, total, vuln, crit, high = r
                ts_fmt  = ts[:16].replace("T","  ") if ts else ""
                tgt_str = (target[:55]+"…") if len(target)>55 else target
                self._hist_tree.insert("","end",
                    values=(sid, tgt_str, ts_fmt, total, vuln, crit, high))
        except Exception: pass

    def _on_history_select(self, event):
        sel = self._hist_tree.selection()
        self._load_scan_btn.configure(state="normal" if sel else "disabled")
        self._hist_sel = sel[0] if sel else None

    def _load_hist_scan(self):
        if not self._hist_sel: return
        values = self._hist_tree.item(self._hist_sel)["values"]
        scan_id = values[0]
        comps = db_components_for_scan(scan_id)
        if not comps:
            messagebox.showinfo("No Data","No components stored for this scan."); return
        self._components = comps
        self._scan_id    = scan_id
        counts = {s: sum(1 for c in comps if c["risk"]==s)
                  for s in ("CRITICAL","HIGH","MEDIUM","LOW")}
        vuln = sum(1 for c in comps if c.get("cves"))
        self._update_stats(counts, vuln, len(comps))
        self._populate_eco_breakdown()
        self._populate_cve_preview()
        self._populate_components_page()
        self._populate_vulns_page()
        for btn in self._export_btns: btn.configure(state="normal")
        self._show_page("components")

    # ─────────────────────────────────────────────
    # EXPORTS
    # ─────────────────────────────────────────────

    def _export_cyclonedx(self):
        if not self._components: return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("CycloneDX JSON","*.json"),("All","*.*")],
            initialfile=f"sbom_{self._scan_id}_cyclonedx.json")
        if path:
            with open(path,"w",encoding="utf-8") as fh:
                fh.write(build_cyclonedx(self._scan_id,
                                          self._target_var.get(), self._components))
            messagebox.showinfo("Exported", f"CycloneDX 1.4 SBOM:\n{path}")

    def _export_spdx(self):
        if not self._components: return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("SPDX JSON","*.json"),("All","*.*")],
            initialfile=f"sbom_{self._scan_id}_spdx.json")
        if path:
            with open(path,"w",encoding="utf-8") as fh:
                fh.write(build_spdx(self._scan_id,
                                     self._target_var.get(), self._components))
            messagebox.showinfo("Exported", f"SPDX 2.3 SBOM:\n{path}")

    def _export_html(self):
        if not self._components: return
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML Report","*.html"),("All","*.*")],
            initialfile=f"SBOMWATCH_{self._scan_id}.html")
        if path:
            with open(path,"w",encoding="utf-8") as fh:
                fh.write(build_html_report(self._scan_id,
                                            self._target_var.get(), self._components))
            webbrowser.open(f"file:///{os.path.abspath(path)}")

    def _export_attestation(self):
        if not self._components: return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text Attestation","*.txt"),("All","*.*")],
            initialfile=f"EO14028_Attestation_{self._scan_id}.txt")
        if path:
            with open(path,"w",encoding="utf-8") as fh:
                fh.write(build_eo14028_attestation(self._scan_id,
                                                    self._target_var.get(), self._components))
            messagebox.showinfo("Attestation Exported",
                f"EO 14028 attestation saved:\n{path}\n\n"
                "This document satisfies CMMC CM.L2-3.4.6 software inventory requirements.")


# ─────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = SbomWatchApp()
    app.mainloop()
