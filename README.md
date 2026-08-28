# URL Phishing Detector

A lightweight browser extension + backend that scans URLs for phishing, malware, and other threats in real time.

Drop the extension into Chrome, run the Python backend, and click **Scan** on any page.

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
│       ├── url_intelligence.py # Core analysis pipeline (ML removed)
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
└── package_extension.py
```

## Quick Start

### 1. Backend

```bash
# Clone the repo
git clone https://github.com/your-username/url-phishing-detector.git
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

## License

MIT — see [LICENSE](LICENSE).
