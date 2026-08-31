# 🛡️ PhishShield — Phishing Detection System

A Python/Flask web application that analyzes suspicious URLs and message content for potential phishing attacks using NLP-based keyword analysis, URL pattern matching, and a risk-scoring engine.

---

## Features

- **URL Scanner** — Detects IP-based URLs, suspicious TLDs, brand impersonation, obfuscation, redirect tricks, phishing keywords
- **Message Scanner** — NLP analysis for urgency language, threat words, reward bait, authority impersonation, suspicious links
- **Risk Scoring** — 0–100 score with levels: LOW / MEDIUM / HIGH / CRITICAL
- **Dashboard** — Real-time threat alerts table, stats bar, security recommendations
- **REST API** — JSON endpoints for programmatic use

---

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the server
python app.py

# 3. Open browser
# http://localhost:5000
```

---

## API Reference

| Method | Endpoint | Body | Description |
|--------|----------|------|-------------|
| POST | `/api/analyze/url` | `{"url": "..."}` | Analyze a URL |
| POST | `/api/analyze/message` | `{"message": "..."}` | Analyze message text |
| GET | `/api/alerts` | — | Get last 50 alerts |
| POST | `/api/alerts/clear` | — | Clear all alerts |
| GET | `/api/stats` | — | Get threat counts |

### Example Response

```json
{
  "id": 1,
  "type": "URL",
  "target": "http://paypal-secure-login.xyz/account/verify.php",
  "score": 78,
  "level": "CRITICAL",
  "reasons": [
    "URL contains a well-known brand name not in the registered domain",
    "URL does not use HTTPS",
    "Suspicious TLD detected: .xyz",
    "URL contains phishing-related keywords"
  ],
  "timestamp": "2026-08-31T10:00:00Z"
}
```

---

## Project Structure

```
phishshield/
├── app.py                    # Flask app & routes
├── requirements.txt
├── detector/
│   ├── url_analyzer.py       # URL feature extraction
│   ├── message_analyzer.py   # NLP message feature extraction
│   └── risk_scorer.py        # Risk scoring engine
├── templates/
│   └── dashboard.html        # Main dashboard UI
└── static/
    ├── css/style.css
    └── js/app.js
```
