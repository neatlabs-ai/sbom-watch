@echo off
title SBOMWATCH v1.0 — Software Bill of Materials Generator — NEATLABS
color 0B

echo.
echo  ╔══════════════════════════════════════════════════════════════╗
echo  ║   SBOMWATCH v1.0  —  SBOM Generator ^& Vulnerability Monitor  ║
echo  ║   NEATLABS  ·  Security 360, LLC  (VOSB)                   ║
echo  ║   MIT License  ·  github.com/neatlabs-ai/sbom-watch        ║
echo  ╚══════════════════════════════════════════════════════════════╝
echo.
echo  Coverage: Python · Node · Go · Rust · Ruby · Java · .NET · Docker · Actions
echo  CVE Data: OSV.dev (no API key required)
echo  Exports:  CycloneDX 1.4 · SPDX 2.3 · HTML · EO 14028 Attestation
echo.

python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Python not found. Install Python 3.9+ from python.org
    pause
    exit /b 1
)

echo  [*] Checking dependencies...
pip install customtkinter openai==0.28 --quiet --disable-pip-version-check

echo  [*] Launching SBOMWATCH v1.0...
echo.

:: Optional: set credentials here or paste them in the UI
:: set GITHUB_TOKEN=ghp_your-token-here
:: set OPENAI_API_KEY=sk-your-key-here

python sbomwatch.py
if %errorlevel% neq 0 (
    echo.
    echo  [ERROR] Launch failed. Check Python and dependencies.
    pause
)
