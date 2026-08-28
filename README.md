<p align="center">
  <h1 align="center">URL Phishing Detector</h1>
  <p align="center">AI-assisted URL phishing detection with a Chrome extension — SSL, WHOIS, DNS, typosquatting, and heuristic risk scoring.</p>
</p>

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.8+-3776AB?logo=python&logoColor=white" alt="Python"></a>
  <a href="https://fastapi.tiangolo.com/"><img src="https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white" alt="FastAPI"></a>
  <a href="https://developer.chrome.com/docs/extensions/"><img src="https://img.shields.io/badge/Chrome_Extension-MV3-4285F4?logo=googlechrome&logoColor=white" alt="Chrome Extension MV3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License: MIT"></a>
</p>

---

A lightweight browser extension + backend that scans URLs for phishing, malware, and other threats in real time. Drop the extension into Chrome, run the Python backend, and click **Scan** on any page.

## Features

- **SSL Certificate Validation** — checks certificate chain, expiry, and issuer trust
- **WHOIS Domain Intelligence** — domain age, registrar, and registration details
- **DNS Resolution** — A/AAAA/MX/TXT record analysis and anomaly detection
- **Typosquatting Detection** — Levenshtein distance, homoglyphs, and keyword stuffing
- **Certificate Transparency** — monitors CT logs for suspicious certificate issuance
- **Subdomain Enumeration** — detects excessive or suspicious subdomain depth
- **IP Geolocation & Reputation** — locates servers and flags high-risk regions
- **Heuristic Rule Engine** — ~40 hand-crafted rules for known phishing patterns
- **Risk Scoring** — 0–100 score with SAFE / SUSPICIOUS / MALICIOUS verdict
- **Chrome Extension** — one-click scanning with a skeuomorphic gauge UI

## Demo

<!-- Replace this with an actual screenshot or GIF once captured -->
<!-- Place your image at docs/screenshot.png and uncomment the line below -->
<!-- ![Extension popup showing a scan result](docs/screenshot.png) -->

*Screenshots coming soon — load the extension and try it yourself!*

## How It Works

1. The **Chrome extension** captures the current tab URL and sends it to the backend API
2. The **Python backend** runs a multi-module analysis pipeline:
   - SSL certificate validation
   - WHOIS domain age & registrar checks
   - DNS resolution & record analysis
   - Typosquatting detection (Levenshtein, homoglyphs, keyword stuffing)
   - IP geolocation & reputation
   - Certificate Transparency log checks
   - Subdomain enumeration
   - Rule-based heuristic engine (~40 rules)
3. A risk score (0-100) and verdict (SAFE / SUSPICIOUS / MALICIOUS) are returned to the extension

## Project Structure

```
url-phishing-detector/
├── backend/
│   ├── main.py                 # FastAPI entry point
│   ├── routes/
│   │   └── extension.py        # /api/extension/scan & /api/extension/status
│   └── modules/
│       ├── url_intelligence.py # Core analysis pipeline
│       └── rule_engine.py      # Heuristic rule engine
├── extension/                  # Chrome extension (load as unpacked)
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   ├── popup.html
│   ├── popup.js
│   └── icons/
├── requirements.txt
├── .env.example
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── CHANGELOG.md
└── package_extension.py
```

## Quick Start

### 1. Backend

```bash
# Clone the repo
git clone https://github.com/sachikavr-ux/url-phishing-detector.git
cd url-phishing-detector

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/Mac
# .venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt

# (Optional) Configure
cp .env.example .env
# Edit .env to change HOST or PORT if needed

# Start the server
uvicorn backend.main:app --host 127.0.0.1 --port 8001
```

The API will be available at `http://127.0.0.1:8001`. Interactive docs at `http://127.0.0.1:8001/docs`.

### 2. Chrome Extension

1. Open `chrome://extensions` in Chrome
2. Enable **Developer mode** (top right toggle)
3. Click **Load unpacked**
4. Select the `extension/` folder from this repo
5. The extension icon appears in your toolbar

### 3. Scan a URL

- Navigate to any webpage
- Click the extension icon
- Click **Scan** to analyze the current page URL
- View the risk score, verdict, and threat summary

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/extension/scan` | Scan a URL. Body: `{"url": "https://example.com"}` |
| `GET` | `/api/extension/status` | Backend health check |
| `GET` | `/health` | Simple health ping |

## Configuration

Environment variables (set in `.env` file or as OS env vars):

| Variable | Default | Description |
|----------|---------|-------------|
| `HOST` | `127.0.0.1` | Backend bind address |
| `PORT` | `8001` | Backend port |

## What Was Removed

This is a trimmed version of a larger platform. The following were intentionally excluded:

- **ML classifier** (DistilBERT) — the URL intelligence module returns `UNKNOWN` with an `ml_disabled` note
- **Email scanning** — the original platform included email threat analysis; this version focuses on URLs only
- **Flask dashboard** — no web dashboard; the extension popup is the only UI
- **Database** — no persistence; all analysis is stateless
- **Authentication** — no auth layer; intended for local use

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

This tool is provided for **educational and defensive security research purposes only**. It should not be relied upon as the sole source of truth for phishing decisions. Always use multiple verification methods and exercise caution when visiting unfamiliar URLs. The authors assume no responsibility for misuse.
