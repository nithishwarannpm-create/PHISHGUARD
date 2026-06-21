# PhishGuard — Phishing Email Detection Web Application

A complete, self-contained web application that analyzes pasted email content
for phishing indicators using **rule-based heuristics only** — no AI, no
machine learning, no external APIs. Every result is fully explainable and
traceable to a concrete, documented rule.

---

## Features

- **Modern, responsive UI** with a dark "security console" theme
- Paste any email content and get an instant scan
- **Detection result**: `Safe` / `Suspicious` / `Phishing`
- **Risk score**: 0–100, visualized with an animated radial gauge
- **Suspicious keywords found**: credential-harvesting & urgency language
- **URLs extracted**, each flagged for:
  - IP-address-based hosts (e.g. `http://192.168.1.1/login`)
  - Known shortened-link services (`bit.ly`, `tinyurl.com`, etc.)
  - Structurally suspicious patterns (`@` tricks, excessive hyphens/subdomains, risky TLDs)
- **Security recommendations** tailored to the verdict
- Input validation, length limits, and graceful error handling throughout

---

## Project Structure

```
project/
├── app.py                # Flask server: routes, validation, error handling
├── detector.py            # Rule-based phishing detection engine
├── requirements.txt       # Python dependencies
├── templates/
│   └── index.html          # Main page
├── static/
│   ├── style.css            # Console-themed styling
│   └── script.js             # Frontend logic (fetch + rendering)
└── README.md
```

---

## Getting Started

### 1. Requirements
- Python 3.8+

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the application
```bash
python app.py
```

### 4. Open in your browser
```
http://127.0.0.1:5000
```

Click **"Load Sample Phishing Email"** to instantly see the detector in
action, or paste your own email content and click **"Analyze Email"**.

---

## How Detection Works

Detection runs entirely inside `detector.py` (`PhishingDetector.analyze`) and
combines three independent signal sources:

### 1. Keyword Analysis
The email body is scanned (case-insensitively) for phrases commonly found in
phishing attempts, e.g. `verify`, `urgent`, `click here`, `password`,
`account suspended`, `login`, `otp`, `bank account`, `update account`,
`security alert`, and more. A subset of these are flagged specifically as
**credential-harvesting** language, and a subset as **urgency/pressure**
tactics — each contributing its own weighted bonus.

### 2. URL Extraction & Analysis
All URLs are extracted with a regular expression and each one is checked for:
- **IP-based hosts** — a URL pointing directly at an IP address instead of a
  domain name (e.g. `http://192.168.45.12/secure-login`)
- **Shortened URLs** — known link-shortening domains that can hide the real
  destination
- **Structurally suspicious patterns** — `@` redirection tricks, domains with
  excessive subdomain nesting or hyphenation (typosquatting signals), and
  high-risk/disposable TLDs (`.xyz`, `.top`, `.tk`, etc.)
- **Excessive link count** — more than 5 links in a single email

### 3. Risk Scoring
Each finding contributes a capped number of points to a single 0–100 score:

| Finding                          | Points (capped)        |
|-----------------------------------|--------------------------|
| Suspicious keywords                | 5 each, capped at 30      |
| Credential request detected        | +18                        |
| Urgent language detected (2+ cues) | +12                        |
| IP-based URL(s)                    | 20 each, capped at 40      |
| Shortened URL(s)                   | 15 each, capped at 30      |
| Structurally suspicious URL(s)     | 10 each, capped at 30      |
| Excessive links (> 5 total)        | +15                         |

The final score is clamped to **0–100**.

### 4. Classification

| Score Range | Result        |
|-------------|----------------|
| 0–30         | **Safe**         |
| 31–60        | **Suspicious**   |
| 61–100       | **Phishing**     |

---

## API

### `POST /analyze`

**Request body:**
```json
{ "email_content": "Dear Customer, your account has been suspended..." }
```

**Response (200):**
```json
{
  "result": "Phishing",
  "risk_score": 85,
  "keywords_found": ["urgent", "verify", "account suspended", "password", "otp"],
  "urls": [
    {
      "url": "http://192.168.45.12/secure-login",
      "hostname": "192.168.45.12",
      "is_ip_based": true,
      "is_shortened": false,
      "is_suspicious": true
    }
  ],
  "reasons": [
    "5 suspicious keywords/phrases detected",
    "Credential request detected",
    "Urgent language detected",
    "1 IP-address-based URL found"
  ],
  "recommendations": [
    "Do not click any links or download attachments in this email.",
    "Do not reply, or provide any personal, financial, or login information.",
    "Report the email to your IT/security team, then delete it."
  ],
  "stats": { "keyword_count": 5, "url_count": 1 }
}
```

**Error response (400 / 500):**
```json
{ "error": "Email content cannot be empty." }
```

### `GET /health`
Simple liveness check, returns `{"status": "ok"}`.

---

## Security & Engineering Notes

- All user input is validated, trimmed, type-checked, and length-limited
  (50,000 characters) server-side before processing.
- All exceptions are caught and logged server-side; raw stack traces are
  never returned to the client.
- The detection engine is a pure, stateless module with no external network
  calls, file system access, or third-party API dependencies — it cannot
  leak the analyzed content anywhere.
- `app.run(debug=True)` is intended for **local development only**. For any
  production deployment, disable debug mode and serve the app behind a
  production WSGI server such as `gunicorn` or `waitress`, with HTTPS
  termination in front of it.

---

## Disclaimer

PhishGuard is an **educational, rule-based heuristic tool**. It is designed
to surface common phishing patterns, not to serve as a sole or definitive
security control. Sophisticated, novel, or highly targeted phishing emails
may not trigger these rules. Always pair automated tools like this with
trained judgment, official reporting channels, and your organization's
security policies.
