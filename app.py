"""
ThreatPulse - AI-Powered Threat Intelligence Feed Aggregator
Main Flask Application
"""

from flask import Flask, render_template, jsonify, request, session, send_file
from flask_cors import CORS
import json
import os
import io
import csv
import zipfile
from datetime import datetime
from functools import wraps

from modules.feed_collector import FeedCollector
from modules.ioc_parser import IOCParser
from modules.ai_analyzer import AIAnalyzer
from modules.report_generator import ReportGenerator

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "threatpulse-secret-2024")
CORS(app)

# Initialize modules
feed_collector = FeedCollector()
ioc_parser = IOCParser()
ai_analyzer = AIAnalyzer()
report_generator = ReportGenerator()

# Simple user store (in production use a DB)
USERS = {
    "admin": {"password": "admin123", "role": "admin", "name": "Admin User"},
    "analyst": {"password": "analyst123", "role": "analyst", "name": "SOC Analyst"},
}


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated


# ─── Auth Routes ────────────────────────────────────────────────────────────

@app.route("/")
def index():
    if "user" in session:
        return render_template("dashboard.html", user=session["user"])
    return render_template("login.html")


@app.route("/api/login", methods=["POST"])
def login():
    data = request.json
    username = data.get("username", "")
    password = data.get("password", "")

    user = USERS.get(username)
    if user and user["password"] == password:
        session["user"] = {"username": username, "name": user["name"], "role": user["role"]}
        return jsonify({"success": True, "user": session["user"]})
    return jsonify({"success": False, "error": "Invalid credentials"}), 401


@app.route("/api/logout", methods=["POST"])
def logout():
    session.pop("user", None)
    return jsonify({"success": True})


# ─── Dashboard Routes ────────────────────────────────────────────────────────

@app.route("/api/dashboard/stats")
@login_required
def dashboard_stats():
    threats = feed_collector.get_cached_threats()
    iocs = ioc_parser.get_all_iocs(threats)
    feeds = feed_collector.get_feed_sources()

    active = sum(1 for t in threats if t.get("severity") in ["CRITICAL", "HIGH"])
    critical = sum(1 for t in threats if t.get("severity") == "CRITICAL")
    feeds_online = sum(1 for f in feeds if f.get("status") == "online")

    return jsonify({
        "active_threats": active,
        "critical_alerts": critical,
        "iocs_extracted": len(iocs),
        "feeds_online": feeds_online,
        "total_feeds": len(feeds),
        "last_updated": datetime.utcnow().isoformat()
    })


@app.route("/api/threats")
@login_required
def get_threats():
    severity = request.args.get("severity", "")
    source = request.args.get("source", "")
    ioc_type = request.args.get("ioc_type", "")
    search = request.args.get("search", "")
    refresh = request.args.get("refresh", "false") == "true"

    if refresh:
        feed_collector.refresh_feeds()

    threats = feed_collector.get_cached_threats()

    # Filter
    if severity:
        threats = [t for t in threats if t.get("severity") == severity]
    if source:
        threats = [t for t in threats if t.get("source") == source]
    if search:
        threats = [t for t in threats if search.lower() in t.get("title", "").lower()
                   or search.lower() in t.get("summary", "").lower()]

    return jsonify({"threats": threats, "total": len(threats)})


@app.route("/api/threats/<threat_id>")
@login_required
def get_threat_detail(threat_id):
    threats = feed_collector.get_cached_threats()
    threat = next((t for t in threats if t.get("id") == threat_id), None)
    if not threat:
        return jsonify({"error": "Not found"}), 404

    # Extract IOCs
    iocs = ioc_parser.extract_iocs(threat.get("content", "") + " " + threat.get("summary", ""))
    threat["iocs"] = iocs
    return jsonify(threat)


@app.route("/api/analyze", methods=["POST"])
@login_required
def analyze_threat():
    data = request.json
    threat_id = data.get("threat_id")
    threats = feed_collector.get_cached_threats()
    threat = next((t for t in threats if t.get("id") == threat_id), None)

    if not threat:
        return jsonify({"error": "Threat not found"}), 404

    analysis = ai_analyzer.analyze_threat(threat)
    return jsonify({"analysis": analysis})


@app.route("/api/iocs")
@login_required
def get_iocs():
    threats = feed_collector.get_cached_threats()
    ioc_type = request.args.get("type", "")
    all_iocs = ioc_parser.get_all_iocs(threats)

    if ioc_type:
        all_iocs = [i for i in all_iocs if i.get("type") == ioc_type]

    return jsonify({"iocs": all_iocs})


@app.route("/api/feeds")
@login_required
def get_feeds():
    feeds = feed_collector.get_feed_sources()
    return jsonify({"feeds": feeds})


# ─── Download / Export Routes ────────────────────────────────────────────────

@app.route("/api/download/threats")
@login_required
def download_threats():
    fmt = request.args.get("format", "json")
    threats = feed_collector.get_cached_threats()

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=["id", "title", "severity", "source", "published", "summary", "link"])
        writer.writeheader()
        for t in threats:
            writer.writerow({k: t.get(k, "") for k in ["id", "title", "severity", "source", "published", "summary", "link"]})
        output.seek(0)
        return send_file(
            io.BytesIO(output.getvalue().encode()),
            mimetype="text/csv",
            as_attachment=True,
            download_name=f"threats_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        )
    else:
        output = json.dumps(threats, indent=2)
        return send_file(
            io.BytesIO(output.encode()),
            mimetype="application/json",
            as_attachment=True,
            download_name=f"threats_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )


@app.route("/api/download/iocs")
@login_required
def download_iocs():
    threats = feed_collector.get_cached_threats()
    iocs = ioc_parser.get_all_iocs(threats)
    fmt = request.args.get("format", "json")

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=["type", "value", "source", "threat_title"])
        writer.writeheader()
        writer.writerows(iocs)
        output.seek(0)
        return send_file(
            io.BytesIO(output.getvalue().encode()),
            mimetype="text/csv",
            as_attachment=True,
            download_name=f"iocs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        )
    else:
        output = json.dumps(iocs, indent=2)
        return send_file(
            io.BytesIO(output.encode()),
            mimetype="application/json",
            as_attachment=True,
            download_name=f"iocs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )


@app.route("/api/download/report")
@login_required
def download_report():
    threats = feed_collector.get_cached_threats()
    iocs = ioc_parser.get_all_iocs(threats)
    pdf_bytes = report_generator.generate_pdf(threats, iocs)
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"threat_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    )


@app.route("/api/refresh", methods=["POST"])
@login_required
def refresh_feeds():
    feed_collector.refresh_feeds()
    return jsonify({"success": True, "message": "Feeds refreshed"})


@app.route("/api/summary")
@login_required
def get_ai_summary():
    threats = feed_collector.get_cached_threats()
    summary = ai_analyzer.summarize_feed(threats)
    has_key = bool(ai_analyzer.api_key)
    return jsonify({"summary": summary, "has_key": has_key})


@app.route("/api/settings/apikey", methods=["GET"])
@login_required
def get_api_key_status():
    key = ai_analyzer.api_key
    masked = ("*" * (len(key) - 4) + key[-4:]) if len(key) > 4 else ("*" * len(key))
    return jsonify({"configured": bool(key), "masked": masked if key else ""})


@app.route("/api/settings/apikey", methods=["POST"])
@login_required
def set_api_key():
    if session.get("user", {}).get("role") != "admin":
        return jsonify({"error": "Admin only"}), 403
    data = request.json
    key = data.get("api_key", "").strip()
    ai_analyzer.api_key = key
    return jsonify({"success": True, "configured": bool(key)})


if __name__ == "__main__":
    print("🚀 ThreatPulse starting on http://localhost:5000")
    feed_collector.refresh_feeds()
    app.run(debug=True, host="0.0.0.0", port=5000)
