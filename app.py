"""
app.py
------
Flask application entry point for the Phishing Email Detection web app.

Routes:
    GET  /          -> renders the single-page UI
    POST /analyze    -> accepts JSON {"email_content": "<raw email text>"}
                         and returns the detection result as JSON
    GET  /health     -> simple liveness check

All detection logic lives in detector.py. This module is only responsible
for HTTP plumbing: routing, input validation, and error handling.
"""

from flask import Flask, render_template, request, jsonify

from detector import PhishingDetector

app = Flask(__name__)

# Hard limit on how much text we will ever process in a single request.
# Protects the server against unreasonably large payloads.
MAX_EMAIL_LENGTH = 50_000

# A single shared detector instance is safe to reuse: it holds no
# per-request state, only static rule data and pure functions.
detector = PhishingDetector()


@app.route("/")
def index():
    """Serve the single-page application."""
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Analyze submitted email content and return a structured JSON verdict.

    Expected JSON body:
        {"email_content": "<raw email text>"}

    Success response (200):
        {
            "result": "Safe" | "Suspicious" | "Phishing",
            "risk_score": 0-100,
            "keywords_found": [...],
            "urls": [...],
            "reasons": [...],
            "recommendations": [...],
            "stats": {...}
        }

    Error response (400/500):
        {"error": "<message>"}
    """
    try:
        # request.get_json(silent=True) returns None instead of raising on
        # malformed/missing JSON, which lets us return a clean 400 below.
        payload = request.get_json(silent=True)

        if not payload or "email_content" not in payload:
            return jsonify({"error": "Missing 'email_content' field in request body."}), 400

        email_content = payload.get("email_content", "")

        # ---- Input validation -------------------------------------------------
        if not isinstance(email_content, str):
            return jsonify({"error": "'email_content' must be a string."}), 400

        email_content = email_content.strip()

        if not email_content:
            return jsonify({"error": "Email content cannot be empty."}), 400

        if len(email_content) > MAX_EMAIL_LENGTH:
            return jsonify({
                "error": f"Email content exceeds the maximum allowed length of "
                         f"{MAX_EMAIL_LENGTH:,} characters."
            }), 400

        # ---- Run detection ------------------------------------------------------
        result = detector.analyze(email_content)
        return jsonify(result), 200

    except Exception:
        # Defensive catch-all: never leak internal stack traces to the client.
        app.logger.exception("Unhandled error while analyzing email content")
        return jsonify({
            "error": "An internal error occurred while analyzing the email. Please try again."
        }), 500


@app.route("/health")
def health():
    """Lightweight health-check endpoint, useful for uptime monitoring."""
    return jsonify({"status": "ok"}), 200


@app.errorhandler(404)
def not_found(_error):
    return jsonify({"error": "Resource not found."}), 404


@app.errorhandler(405)
def method_not_allowed(_error):
    return jsonify({"error": "Method not allowed."}), 405


if __name__ == "__main__":
    # debug=True (auto-reload + verbose errors) is for local development only.
    # Always disable debug mode and use a production WSGI server (e.g. gunicorn)
    # before deploying this application publicly.
    app.run(debug=True, host="0.0.0.0", port=5000)
