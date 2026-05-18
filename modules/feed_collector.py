"""
Feed Collector Module
Fetches and caches threat intelligence from RSS/Atom feeds
"""

import feedparser
import hashlib
import time
import threading
from datetime import datetime
from modules.ioc_parser import IOCParser

FEED_SOURCES = [
    {"name": "Threatpost", "url": "https://threatpost.com/feed/", "color": "#ef4444"},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "color": "#3b82f6"},
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "color": "#f97316"},
    {"name": "NVD CVE Feed", "url": "https://nvd.nist.gov/feeds/xml/cve/misc/nvd-rss.xml", "color": "#22c55e"},
    {"name": "abuse.ch URLhaus", "url": "https://urlhaus.abuse.ch/feeds/rss/", "color": "#a855f7"},
    {"name": "CIRCL OSINT", "url": "https://www.circl.lu/taxonomies.rss", "color": "#06b6d4"},
    {"name": "SANS ISC", "url": "https://isc.sans.edu/rssfeed_full.xml", "color": "#10b981"},
]

SEVERITY_KEYWORDS = {
    "CRITICAL": ["zero-day", "0-day", "critical", "ransomware", "rce", "remote code execution", "exploit kit", "supply chain"],
    "HIGH": ["high", "phishing", "apt", "backdoor", "trojan", "malware", "data breach", "vulnerability"],
    "MEDIUM": ["medium", "credential", "xss", "sql injection", "ddos", "botnet"],
    "LOW": ["low", "advisory", "update", "patch"],
}

ioc_parser = IOCParser()

class FeedCollector:
    def __init__(self):
        self._cache = []
        self._feed_status = {}
        self._lock = threading.Lock()
        self._last_refresh = None

    def _classify_severity(self, text: str) -> str:
        text_lower = text.lower()
        for severity, keywords in SEVERITY_KEYWORDS.items():
            if any(kw in text_lower for kw in keywords):
                return severity
        return "LOW"

    def _parse_feed(self, source: dict) -> list:
        results = []
        try:
            feed = feedparser.parse(source["url"])
            self._feed_status[source["name"]] = "online"
            for entry in feed.entries[:20]:
                title = getattr(entry, "title", "Untitled")
                summary = getattr(entry, "summary", "")
                link = getattr(entry, "link", "")
                published = getattr(entry, "published", datetime.utcnow().isoformat())
                content = summary + " " + title

                iocs = ioc_parser.extract_iocs(content)
                severity = self._classify_severity(content)

                threat_id = hashlib.md5((title + source["name"]).encode()).hexdigest()[:12]

                results.append({
                    "id": threat_id,
                    "title": title,
                    "summary": summary[:300] + "..." if len(summary) > 300 else summary,
                    "content": content,
                    "link": link,
                    "source": source["name"],
                    "published": published,
                    "severity": severity,
                    "ioc_count": len(iocs),
                    "iocs": iocs,
                    "color": source["color"],
                })
        except Exception as e:
            self._feed_status[source["name"]] = "error"
            print(f"Error fetching {source['name']}: {e}")
        return results

    def refresh_feeds(self):
        print("🔄 Refreshing all feeds...")
        all_threats = []
        threads = []
        results_lock = threading.Lock()

        def fetch(source):
            threats = self._parse_feed(source)
            with results_lock:
                all_threats.extend(threats)

        for source in FEED_SOURCES:
            t = threading.Thread(target=fetch, args=(source,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=15)

        # Sort by severity then time
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        all_threats.sort(key=lambda x: severity_order.get(x["severity"], 99))

        with self._lock:
            self._cache = all_threats
            self._last_refresh = datetime.utcnow().isoformat()

        print(f"✅ Fetched {len(all_threats)} threats from {len(FEED_SOURCES)} feeds")

    def get_cached_threats(self) -> list:
        with self._lock:
            if not self._cache:
                # Return demo data if no live data yet
                return self._demo_threats()
            return list(self._cache)

    def get_feed_sources(self) -> list:
        sources = []
        for src in FEED_SOURCES:
            name = src["name"]
            count = sum(1 for t in self._cache if t.get("source") == name)
            sources.append({
                "name": name,
                "url": src["url"],
                "color": src["color"],
                "status": self._feed_status.get(name, "unknown"),
                "count": count,
            })
        return sources

    def _demo_threats(self) -> list:
        """Fallback demo data when feeds are unavailable"""
        return [
            {
                "id": "demo001",
                "title": "New Cl0p Ransomware Campaign Exploiting MOVEit Zero-Day",
                "summary": "A critical ransomware campaign has been identified exploiting a zero-day vulnerability in MOVEit Transfer software. Multiple organizations across healthcare and finance sectors have been impacted.",
                "content": "Indicators include IPs 185.220.101.45, 192.168.1.100 and domains evil-c2.ru, malware-host.com and hash d41d8cd98f00b204e9800998ecf8427e",
                "link": "https://threatpost.com",
                "source": "Threatpost",
                "published": datetime.utcnow().isoformat(),
                "severity": "CRITICAL",
                "ioc_count": 6,
                "iocs": [
                    {"type": "IP Address", "value": "185.220.101.45", "source": "Threatpost", "threat_title": "Cl0p Ransomware"},
                    {"type": "Domain", "value": "evil-c2.ru", "source": "Threatpost", "threat_title": "Cl0p Ransomware"},
                ],
                "color": "#ef4444",
            },
            {
                "id": "demo002",
                "title": "APT29 Phishing Campaign Targeting Government Entities",
                "summary": "Russian state-sponsored threat actor APT29 (Cozy Bear) has been observed conducting a large-scale phishing campaign targeting government agencies and diplomatic missions.",
                "content": "Phishing URLs observed: http://gov-portal.fake.com/login, mailto:phishing@spear.ru",
                "link": "https://krebsonsecurity.com",
                "source": "Krebs on Security",
                "published": datetime.utcnow().isoformat(),
                "severity": "HIGH",
                "ioc_count": 4,
                "iocs": [],
                "color": "#3b82f6",
            },
            {
                "id": "demo003",
                "title": "Critical RCE Vulnerability in Cisco IOS XE — PoC Released",
                "summary": "A critical remote code execution vulnerability (CVE-2023-20198) has been discovered in Cisco IOS XE. A proof-of-concept exploit has been publicly released, increasing the urgency for patching.",
                "content": "CVE-2023-20198 affects Cisco IOS XE web UI. CVSS score 10.0.",
                "link": "https://bleepingcomputer.com",
                "source": "BleepingComputer",
                "published": datetime.utcnow().isoformat(),
                "severity": "CRITICAL",
                "ioc_count": 3,
                "iocs": [],
                "color": "#f97316",
            },
            {
                "id": "demo004",
                "title": "LockBit 3.0 Affiliate Using Cobalt Strike Beacons",
                "summary": "Security researchers have identified a LockBit 3.0 affiliate deploying Cobalt Strike beacons as an initial access technique before deploying ransomware payloads.",
                "content": "Cobalt Strike C2: 192.168.99.1:8080, hash abc123def456",
                "link": "https://bleepingcomputer.com",
                "source": "BleepingComputer",
                "published": datetime.utcnow().isoformat(),
                "severity": "HIGH",
                "ioc_count": 4,
                "iocs": [],
                "color": "#f97316",
            },
            {
                "id": "demo005",
                "title": "Malicious PyPI Package Stealing AWS Credentials",
                "summary": "A malicious Python package uploaded to PyPI has been discovered harvesting AWS credentials from developer environments. The package mimics a popular cloud utility library.",
                "content": "Package name: boto3-utils-helper. Hash: 5f4dcc3b5aa765d61d8327deb882cf99",
                "link": "https://isc.sans.edu",
                "source": "SANS ISC",
                "published": datetime.utcnow().isoformat(),
                "severity": "MEDIUM",
                "ioc_count": 3,
                "iocs": [],
                "color": "#10b981",
            },
        ]
