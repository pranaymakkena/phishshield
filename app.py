from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
from detector.url_analyzer import URLAnalyzer
from detector.message_analyzer import MessageAnalyzer
from detector.risk_scorer import RiskScorer
import json
from datetime import datetime

app = Flask(__name__)
CORS(app)

url_analyzer = URLAnalyzer()
message_analyzer = MessageAnalyzer()
risk_scorer = RiskScorer()

# In-memory alert store (replace with DB in production)
alerts = []


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/analyze/url", methods=["POST"])
def analyze_url():
    data = request.get_json()
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"error": "URL is required"}), 400

    url_features = url_analyzer.analyze(url)
    score, level, reasons = risk_scorer.score(url_features)

    alert = {
        "id": len(alerts) + 1,
        "type": "URL",
        "target": url,
        "score": score,
        "level": level,
        "reasons": reasons,
        "features": url_features,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }
    alerts.append(alert)

    return jsonify(alert)


@app.route("/api/analyze/message", methods=["POST"])
def analyze_message():
    data = request.get_json()
    message = data.get("message", "").strip()
    if not message:
        return jsonify({"error": "Message is required"}), 400

    msg_features = message_analyzer.analyze(message)
    score, level, reasons = risk_scorer.score_message(msg_features)

    alert = {
        "id": len(alerts) + 1,
        "type": "Message",
        "target": message[:80] + ("..." if len(message) > 80 else ""),
        "score": score,
        "level": level,
        "reasons": reasons,
        "features": msg_features,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }
    alerts.append(alert)

    return jsonify(alert)


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    return jsonify(list(reversed(alerts[-50:])))


@app.route("/api/alerts/clear", methods=["POST"])
def clear_alerts():
    alerts.clear()
    return jsonify({"message": "Alerts cleared"})


@app.route("/api/stats", methods=["GET"])
def get_stats():
    total = len(alerts)
    critical = sum(1 for a in alerts if a["level"] == "CRITICAL")
    high = sum(1 for a in alerts if a["level"] == "HIGH")
    medium = sum(1 for a in alerts if a["level"] == "MEDIUM")
    low = sum(1 for a in alerts if a["level"] == "LOW")
    return jsonify(
        {
            "total": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
        }
    )


if __name__ == "__main__":
    app.run(debug=True, port=5000)
