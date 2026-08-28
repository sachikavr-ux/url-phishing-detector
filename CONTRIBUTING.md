# Contributing

Contributions are welcome! Here's how to get started:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Make your changes
4. Run the backend to verify (`uvicorn backend.main:app --port 8001`)
5. Load the extension in Chrome and test a scan
6. Commit your changes (`git commit -m "Add my feature"`)
7. Push to the branch (`git push origin feature/my-feature`)
8. Open a Pull Request

## Development Setup

```bash
# Clone your fork
git clone https://github.com/your-username/url-phishing-detector.git
cd url-phishing-detector

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/Mac
# .venv\Scripts\activate   # Windows

# Install dependencies
pip install -r backend/requirements.txt

# Start the backend
uvicorn backend.main:app --port 8001
```

Then load the `extension/` folder in Chrome via `chrome://extensions` → "Load unpacked".

## Guidelines

- Keep changes focused — one feature or fix per PR
- Follow existing code style
- Test the extension scan end-to-end before submitting
- No new heavy dependencies (keep the project lightweight)
