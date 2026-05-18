"""
Report Generator Module
Generates PDF and HTML reports from threat intelligence data
"""

from datetime import datetime
from typing import List, Dict


class ReportGenerator:
    def generate_pdf(self, threats: list, iocs: list) -> bytes:
        """Generate PDF report using reportlab or fpdf2"""
        try:
            from fpdf import FPDF
            return self._generate_with_fpdf(threats, iocs)
        except ImportError:
            pass
        try:
            from reportlab.lib.pagesizes import letter
            return self._generate_with_reportlab(threats, iocs)
        except ImportError:
            pass
        # Fallback: return HTML as bytes
        return self.generate_html_report(threats, iocs).encode()

    def _generate_with_fpdf(self, threats: list, iocs: list) -> bytes:
        from fpdf import FPDF

        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()

        # Header
        pdf.set_font("Helvetica", "B", 20)
        pdf.set_fill_color(15, 23, 42)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 15, "ThreatPulse Intelligence Report", fill=True, ln=True, align="C")

        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(100, 100, 100)
        pdf.cell(0, 8, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')} | ThreatPulse v1.0", ln=True, align="C")
        pdf.ln(5)

        # Stats
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(0, 0, 0)
        pdf.cell(0, 8, "Executive Summary", ln=True)
        pdf.set_font("Helvetica", "", 10)

        critical = sum(1 for t in threats if t.get("severity") == "CRITICAL")
        high = sum(1 for t in threats if t.get("severity") == "HIGH")

        pdf.cell(0, 6, f"Total Threats Analyzed: {len(threats)}", ln=True)
        pdf.cell(0, 6, f"Critical: {critical} | High: {high} | Total IOCs: {len(iocs)}", ln=True)
        pdf.ln(5)

        # Threats
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Threat Intelligence Findings", ln=True)
        pdf.ln(2)

        for i, threat in enumerate(threats[:20]):
            severity = threat.get("severity", "LOW")
            colors = {"CRITICAL": (239, 68, 68), "HIGH": (249, 115, 22),
                      "MEDIUM": (234, 179, 8), "LOW": (34, 197, 94)}
            r, g, b = colors.get(severity, (100, 100, 100))

            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(r, g, b)
            pdf.cell(20, 6, f"[{severity}]", ln=False)
            pdf.set_text_color(0, 0, 0)
            title = threat.get("title", "")[:80]
            pdf.cell(0, 6, title, ln=True)

            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(80, 80, 80)
            summary = threat.get("summary", "")[:200]
            pdf.multi_cell(0, 5, summary)

            pdf.set_text_color(120, 120, 120)
            pdf.cell(0, 5, f"Source: {threat.get('source', '')} | IOCs: {threat.get('ioc_count', 0)}", ln=True)
            pdf.ln(3)

        # IOCs
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(0, 0, 0)
        pdf.cell(0, 8, "Indicators of Compromise (IOCs)", ln=True)
        pdf.ln(2)

        pdf.set_font("Helvetica", "B", 9)
        pdf.set_fill_color(230, 230, 230)
        pdf.cell(40, 6, "Type", fill=True, border=1)
        pdf.cell(80, 6, "Value", fill=True, border=1)
        pdf.cell(70, 6, "Source", fill=True, border=1, ln=True)

        pdf.set_font("Helvetica", "", 8)
        for ioc in iocs[:50]:
            pdf.cell(40, 5, ioc.get("type", ""), border=1)
            pdf.cell(80, 5, ioc.get("value", "")[:40], border=1)
            pdf.cell(70, 5, ioc.get("source", "")[:30], border=1, ln=True)

        return pdf.output()

    def generate_html_report(self, threats: list, iocs: list) -> str:
        critical = sum(1 for t in threats if t.get("severity") == "CRITICAL")
        high = sum(1 for t in threats if t.get("severity") == "HIGH")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")

        threat_rows = ""
        for t in threats[:30]:
            sev = t.get("severity", "LOW")
            color = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#22c55e"}.get(sev, "#888")
            threat_rows += f"""
            <tr>
                <td><span style="color:{color};font-weight:bold">{sev}</span></td>
                <td>{t.get('title','')}</td>
                <td>{t.get('source','')}</td>
                <td>{t.get('ioc_count',0)}</td>
            </tr>"""

        ioc_rows = ""
        for ioc in iocs[:50]:
            ioc_rows += f"""
            <tr>
                <td>{ioc.get('type','')}</td>
                <td><code>{ioc.get('value','')}</code></td>
                <td>{ioc.get('source','')}</td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>ThreatPulse Report</title>
<style>
body{{font-family:Arial,sans-serif;margin:40px;color:#1e293b}}
h1{{color:#0f172a;border-bottom:3px solid #ef4444;padding-bottom:10px}}
h2{{color:#1e40af;margin-top:30px}}
table{{width:100%;border-collapse:collapse;margin:15px 0}}
th{{background:#0f172a;color:white;padding:8px;text-align:left}}
td{{padding:7px;border-bottom:1px solid #e2e8f0}}
tr:hover{{background:#f8fafc}}
.stat-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin:20px 0}}
.stat-box{{background:#f1f5f9;padding:15px;border-radius:8px;text-align:center}}
.stat-num{{font-size:28px;font-weight:bold;color:#1e40af}}
code{{background:#f1f5f9;padding:2px 5px;border-radius:3px;font-size:12px}}
</style></head>
<body>
<h1>🛡️ ThreatPulse Intelligence Report</h1>
<p>Generated: {now} | ThreatPulse Threat Intelligence Platform v1.0</p>
<div class="stat-grid">
<div class="stat-box"><div class="stat-num">{len(threats)}</div>Total Threats</div>
<div class="stat-box"><div class="stat-num" style="color:#ef4444">{critical}</div>Critical</div>
<div class="stat-box"><div class="stat-num" style="color:#f97316">{high}</div>High</div>
<div class="stat-box"><div class="stat-num" style="color:#3b82f6">{len(iocs)}</div>IOCs</div>
</div>
<h2>Threat Intelligence Findings</h2>
<table><tr><th>Severity</th><th>Title</th><th>Source</th><th>IOCs</th></tr>
{threat_rows}</table>
<h2>Indicators of Compromise</h2>
<table><tr><th>Type</th><th>Value</th><th>Source</th></tr>
{ioc_rows}</table>
</body></html>"""
