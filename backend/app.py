"""
HawkEye — PrivacyPilot AI (Standalone Backend)

Rule-based sensitive data detection, selective redaction, and risk scoring
backend built with Flask and Python's re module.
"""

import re
from flask import Flask, jsonify, request
from flask_cors import CORS

# Application configuration constants
SERVICE_NAME = "HawkEye Privacy API"
MAX_INPUT_LENGTH = 10000
MAX_RISK_SCORE = 100

# Rule-based risk points per detected item type
RISK_WEIGHTS = {
    "EMAIL": 35,
    "PHONE": 40,
}

# Email regex: matches standard email addresses such as student@example.com
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b"
)

# Indian mobile number regex:
# Matches 10-digit mobile numbers starting with 6-9, with optional +91 or 91
# prefix and optional single space/hyphen separator after the 5th digit.
# Lookarounds prevent false positives inside longer IDs, decimals, or words.
PHONE_PATTERN = re.compile(
    r"(?<![\dA-Za-z+._-])"
    r"(?:\+91[-\s]?|91[-\s]?)?"
    r"[6-9]\d{4}[-\s]?\d{5}"
    r"(?![\dA-Za-z])(?!\.\d)(?!-\d)"
)


def detect_sensitive_data(text):
    """Find non-overlapping email and Indian mobile number matches in text."""
    matches = []
    email_spans = []

    for match in EMAIL_PATTERN.finditer(text):
        start, end = match.span()
        email_spans.append((start, end))
        matches.append(
            {
                "type": "EMAIL",
                "value": match.group(),
                "start": start,
                "end": end,
            }
        )

    for match in PHONE_PATTERN.finditer(text):
        start, end = match.span()
        # Skip phone matches that overlap with a detected email address
        overlaps_email = any(
            not (end <= e_start or start >= e_end) for e_start, e_end in email_spans
        )
        if overlaps_email:
            continue

        matches.append(
            {
                "type": "PHONE",
                "value": match.group(),
                "start": start,
                "end": end,
            }
        )

    # Sort matches by appearance order in the original text
    matches.sort(key=lambda item: item["start"])
    return matches


def redact_text(text, matches):
    """Replace matched spans with type placeholders while preserving all other text."""
    if not matches:
        return text

    parts = []
    last_index = 0

    for item in matches:
        parts.append(text[last_index : item["start"]])
        parts.append(f"[{item['type']}]")
        last_index = item["end"]

    parts.append(text[last_index:])
    return "".join(parts)


def calculate_risk_score(matches):
    """Compute a rule-based risk score capped at MAX_RISK_SCORE (100)."""
    if not matches:
        return 0

    total = sum(RISK_WEIGHTS.get(item["type"], 0) for item in matches)
    return min(total, MAX_RISK_SCORE)


def create_app():
    """Create and configure the standalone Flask application."""
    app = Flask(__name__)

    # Restrict total request payload size to avoid oversized requests
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

    # Enable default CORS without restricting to a specific frontend yet
    CORS(app)

    @app.route("/health", methods=["GET"])
    def health_check():
        """Return service health status."""
        return jsonify({"status": "healthy", "service": SERVICE_NAME}), 200

    @app.route("/scan", methods=["POST"])
    def scan_text():
        """Validate input text, detect sensitive data, redact it, and score risk."""
        payload = request.get_json(silent=True)

        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON payload."}), 400

        if "text" not in payload:
            return jsonify({"error": "Missing 'text' field."}), 400

        text = payload["text"]

        if not isinstance(text, str):
            return jsonify({"error": "The 'text' field must be a string."}), 400

        if not text.strip():
            return jsonify({"error": "The 'text' field cannot be empty."}), 400

        if len(text) > MAX_INPUT_LENGTH:
            return (
                jsonify(
                    {
                        "error": (
                            f"Input text exceeds maximum length of "
                            f"{MAX_INPUT_LENGTH} characters."
                        )
                    }
                ),
                400,
            )

        matches = detect_sensitive_data(text)
        redacted = redact_text(text, matches)
        risk_score = calculate_risk_score(matches)

        detected_items = [
            {"type": item["type"], "value": item["value"]} for item in matches
        ]

        return (
            jsonify(
                {
                    "detected": detected_items,
                    "risk_score": risk_score,
                    "redacted_text": redacted,
                }
            ),
            200,
        )

    @app.errorhandler(400)
    def handle_bad_request(_error):
        return jsonify({"error": "Bad request."}), 400

    @app.errorhandler(404)
    def handle_not_found(_error):
        return jsonify({"error": "Endpoint not found."}), 404

    @app.errorhandler(405)
    def handle_method_not_allowed(_error):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(413)
    def handle_payload_too_large(_error):
        return jsonify({"error": "Request payload is too large."}), 413

    @app.errorhandler(500)
    def handle_internal_error(_error):
        return jsonify({"error": "Internal server error."}), 500

    return app


app = create_app()

if __name__ == "__main__":
    # Debug mode disabled for safe standalone execution
    app.run(host="127.0.0.1", port=5000, debug=False)
