# 🛡️ ThreatPulse — AI-Powered Threat Intelligence Feed Aggregator

A real-time, full-stack threat intelligence dashboard that aggregates cyber threats from multiple RSS/Atom feeds, extracts IOCs, and uses **Google Gemini AI** for intelligent threat analysis.

---

## 📸 Features

- **Real-time Threat Feed** — Aggregates from Threatpost, Krebs on Security, BleepingComputer, NVD CVE Feed, abuse.ch URLhaus, CIRCL OSINT, SANS ISC
- **Automatic IOC Extraction** — Extracts IP Addresses, Domains, URLs, MD5/SHA1/SHA256 hashes, CVEs, Emails
- **Google Gemini AI Analysis** — Generates executive summaries, MITRE ATT&CK mappings, risk scores, recommended actions
- **Severity Classification** — Auto-classifies threats as CRITICAL / HIGH / MEDIUM / LOW
- **Download/Export** — Export threats and IOCs as JSON, CSV, or full PDF report
- **Authentication** — Login system with role-based access (admin/analyst)
- **Live Updates** — Auto-refresh stats every 30 seconds

---

## 🚀 Quick Start

### 1. Install Dependencies

```bash
cd threatpulse
pip install -r requirements.txt
```

### 2. Set Google Gemini API Key

Get your free API key from: https://aistudio.google.com/

```bash
# Linux/Mac
export GOOGLE_API_KEY="your-gemini-api-key-here"

# Windows
set GOOGLE_API_KEY=your-gemini-api-key-here
```

> **Note:** Without the API key, the app still works with demo data and basic analysis.

### 3. Run the Application

```bash
python app.py
```

Open your browser: **http://localhost:5000**

---

## 🔐 Login Credentials

| Username | Password | Role |
|----------|----------|------|
| admin | admin123 | Admin |
| analyst | analyst123 | SOC Analyst |

---

## 📁 Project Structure

```
threatpulse/
├── app.py                    # Main Flask application
├── requirements.txt          # Python dependencies
├── modules/
│   ├── __init__.py
│   ├── feed_collector.py     # RSS/Atom feed fetching & caching
│   ├── ioc_parser.py         # IOC extraction with regex
│   ├── ai_analyzer.py        # Google Gemini AI integration
│   └── report_generator.py   # PDF/HTML report generation
└── templates/
    ├── login.html            # Login page
    └── dashboard.html        # Main dashboard UI
```

---

## 🔌 Feed Sources

| Source | Type | Focus |
|--------|------|-------|
| Threatpost | RSS | General cybersecurity news |
| Krebs on Security | RSS | Investigative security journalism |
| BleepingComputer | RSS | Malware, ransomware, vulnerabilities |
| NVD CVE Feed | XML | CVE vulnerability database |
| abuse.ch URLhaus | RSS | Malicious URLs |
| CIRCL OSINT | RSS | Open-source intelligence |
| SANS ISC | RSS | Internet Storm Center |

---

## 📥 Export Options

- **Threats JSON** — All threats as structured JSON
- **Threats CSV** — Spreadsheet-friendly format
- **IOCs JSON** — All extracted indicators
- **IOCs CSV** — IOCs in CSV format
- **PDF Report** — Full formatted intelligence report

---

## 🤖 AI Analysis (Google Gemini)

Each threat can be analyzed by clicking it in the dashboard. The AI provides:
- Executive summary (CISO-ready)
- Threat actor attribution
- Attack vector identification
- Affected systems
- MITRE ATT&CK technique mappings
- Risk score (0–100)
- Recommended remediation actions
- Confidence level

---

## ⚙️ Configuration

Edit `modules/feed_collector.py` to add custom RSS feeds:

```python
FEED_SOURCES = [
    {"name": "My Feed", "url": "https://example.com/feed.xml", "color": "#ff0000"},
    ...
]
```

---

## 📦 Tech Stack

- **Backend:** Python, Flask, feedparser
- **Frontend:** HTML5, CSS3, Vanilla JavaScript
- **AI:** Google Gemini 1.5 Flash API
- **IOC Extraction:** Python regex
- **Reports:** fpdf2 (PDF generation)
- **Feeds:** RSS/Atom via feedparser

---

## 🏗️ API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/login` | Authenticate user |
| POST | `/api/logout` | Sign out |
| GET | `/api/dashboard/stats` | Dashboard statistics |
| GET | `/api/threats` | Get all threats (filterable) |
| GET | `/api/threats/<id>` | Get threat detail with IOCs |
| POST | `/api/analyze` | AI analysis for a threat |
| GET | `/api/iocs` | Get all IOCs |
| GET | `/api/feeds` | Get feed source status |
| POST | `/api/refresh` | Trigger feed refresh |
| GET | `/api/download/threats` | Download threats (json/csv) |
| GET | `/api/download/iocs` | Download IOCs (json/csv) |
| GET | `/api/download/report` | Download PDF report |
