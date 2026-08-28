# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [1.0.0] - 2026-08-28

### Added

- FastAPI backend with `/api/extension/scan` and `/api/extension/status` endpoints
- URL intelligence module: SSL, WHOIS, DNS, typosquatting, CT log, and subdomain checks
- Heuristic rule engine with ~40 phishing detection rules
- Chrome extension (Manifest V3) with skeuomorphic gauge UI
- One-click URL scanning from the browser toolbar
- Auto-scan on navigation toggle
- Scan history with expandable threat flags
- Backend status indicator
- Responsive layout for popup and wider viewports
- Risk scoring (0–100) with SAFE / SUSPICIOUS / MALICIOUS verdicts
- Trusted domain allowlist to skip known-safe sites
