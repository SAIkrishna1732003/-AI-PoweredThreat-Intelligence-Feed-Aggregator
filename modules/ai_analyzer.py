"""
AI Analyzer Module
Uses Google Gemini API for threat intelligence analysis and summarization
"""

import os
import json
import requests
from datetime import datetime


class AIAnalyzer:
    def __init__(self):
        self._api_key = os.environ.get("GOOGLE_API_KEY", "")
        self.model = "gemini-1.5-flash"
        self.base_url = "https://generativelanguage.googleapis.com/v1beta/models"

    @property
    def api_key(self):
        # Always read from env at call time so runtime updates take effect
        return os.environ.get("GOOGLE_API_KEY", self._api_key)

    @api_key.setter
    def api_key(self, value):
        self._api_key = value
        if value:
            os.environ["GOOGLE_API_KEY"] = value
        else:
            os.environ.pop("GOOGLE_API_KEY", None)

    def _call_gemini(self, prompt: str) -> str:
        if not self.api_key:
            return self._fallback_analysis(prompt)

        url = f"{self.base_url}/{self.model}:generateContent?key={self.api_key}"
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0.3,
                "maxOutputTokens": 1024,
            },
        }

        try:
            resp = requests.post(url, json=payload, timeout=20)
            resp.raise_for_status()
            data = resp.json()
            return data["candidates"][0]["content"]["parts"][0]["text"]
        except Exception as e:
            print(f"Gemini API error: {e}")
            return self._fallback_analysis(prompt)

    def analyze_threat(self, threat: dict) -> dict:
        title = threat.get("title", "")
        summary = threat.get("summary", "")
        severity = threat.get("severity", "")
        iocs = threat.get("iocs", [])
        source = threat.get("source", "")

        ioc_list = "\n".join([f"- {i['type']}: {i['value']}" for i in iocs[:10]])

        prompt = f"""You are a cybersecurity threat intelligence analyst. Analyze this threat and provide a structured response in JSON format ONLY (no markdown, no extra text).

Threat: {title}
Source: {source}
Severity: {severity}
Summary: {summary}
IOCs Found:
{ioc_list if ioc_list else "None extracted"}

Respond with exactly this JSON structure:
{{
  "executive_summary": "2-3 sentence executive summary for CISO",
  "threat_actor": "Identified or suspected threat actor (Unknown if not clear)",
  "attack_vector": "Primary attack vector/technique",
  "affected_systems": ["list", "of", "affected", "systems"],
  "recommended_actions": ["action 1", "action 2", "action 3"],
  "mitre_techniques": ["T1566 - Phishing", "T1059 - Command Execution"],
  "risk_score": 85,
  "confidence": "HIGH"
}}"""

        raw = self._call_gemini(prompt)

        try:
            # Strip markdown if present
            clean = raw.strip().replace("```json", "").replace("```", "").strip()
            return json.loads(clean)
        except Exception:
            return {
                "executive_summary": f"This {severity} severity threat involves {title}. Immediate investigation recommended.",
                "threat_actor": "Unknown",
                "attack_vector": "Unknown",
                "affected_systems": ["Network Infrastructure", "Endpoints"],
                "recommended_actions": [
                    "Investigate affected systems immediately",
                    "Block identified IOCs at perimeter",
                    "Enable enhanced logging and monitoring",
                    "Notify incident response team",
                ],
                "mitre_techniques": ["T1566 - Phishing", "T1059 - Command Execution"],
                "risk_score": 75 if severity == "HIGH" else (90 if severity == "CRITICAL" else 50),
                "confidence": "MEDIUM",
            }

    def _fallback_analysis(self, prompt: str) -> str:
        return json.dumps({
            "executive_summary": "AI analysis unavailable. Configure GOOGLE_API_KEY for live analysis. Manual review recommended.",
            "threat_actor": "Unknown",
            "attack_vector": "Unknown",
            "affected_systems": ["Unknown"],
            "recommended_actions": ["Configure Google API key for AI analysis", "Manually review threat details"],
            "mitre_techniques": [],
            "risk_score": 50,
            "confidence": "LOW",
        })

    def summarize_feed(self, threats: list) -> str:
        if not threats:
            return "No threats available for summarization."

        top = threats[:5]
        threat_list = "\n".join([
            f"- [{t['severity']}] {t['title']} (Source: {t['source']})"
            for t in top
        ])

        prompt = f"""You are a senior threat intelligence analyst. Provide a concise daily threat briefing (3-4 sentences) covering the most important threats from today's feed.

Today's top threats:
{threat_list}

Write a professional briefing paragraph for a SOC team."""

        return self._call_gemini(prompt)
