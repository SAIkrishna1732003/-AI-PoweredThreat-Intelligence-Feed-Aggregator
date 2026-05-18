"""
IOC Parser Module
Extracts Indicators of Compromise from threat intelligence text
"""

import re
from typing import List, Dict


class IOCParser:
    # Regex patterns for IOC extraction
    PATTERNS = {
        "IP Address": re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        ),
        "Domain": re.compile(
            r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
            r"(?:com|net|org|io|ru|cn|cc|biz|info|xyz|top|tk|pw|ml|ga|cf|gq|gov|edu|mil|int)\b",
            re.IGNORECASE,
        ),
        "URL": re.compile(
            r"https?://(?:[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+)",
            re.IGNORECASE,
        ),
        "MD5 Hash": re.compile(r"\b[a-fA-F0-9]{32}\b"),
        "SHA1 Hash": re.compile(r"\b[a-fA-F0-9]{40}\b"),
        "SHA256 Hash": re.compile(r"\b[a-fA-F0-9]{64}\b"),
        "CVE": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
        "Email": re.compile(
            r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
        ),
    }

    # Private IP ranges to exclude
    PRIVATE_IPS = re.compile(
        r"^(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.0\.0\.1)"
    )

    # Common false-positive domains to skip
    SKIP_DOMAINS = {
        "example.com", "google.com", "microsoft.com", "github.com",
        "youtube.com", "twitter.com", "facebook.com", "amazon.com",
        "cloudflare.com", "akamai.com", "w3.org", "mozilla.org",
    }

    def extract_iocs(self, text: str) -> List[Dict]:
        iocs = []
        seen = set()

        for ioc_type, pattern in self.PATTERNS.items():
            matches = pattern.findall(text)
            for match in matches:
                value = match.strip()

                # Skip duplicates
                key = f"{ioc_type}:{value.lower()}"
                if key in seen:
                    continue
                seen.add(key)

                # Skip private IPs
                if ioc_type == "IP Address" and self.PRIVATE_IPS.match(value):
                    continue

                # Skip benign domains
                if ioc_type == "Domain" and value.lower() in self.SKIP_DOMAINS:
                    continue

                # Skip very short domains (false positives)
                if ioc_type == "Domain" and len(value) < 6:
                    continue

                iocs.append({"type": ioc_type, "value": value})

        return iocs

    def get_all_iocs(self, threats: list) -> List[Dict]:
        all_iocs = []
        seen = set()

        for threat in threats:
            content = threat.get("content", "") + " " + threat.get("summary", "")
            iocs = self.extract_iocs(content)
            for ioc in iocs:
                key = f"{ioc['type']}:{ioc['value'].lower()}"
                if key not in seen:
                    seen.add(key)
                    all_iocs.append({
                        **ioc,
                        "source": threat.get("source", ""),
                        "threat_title": threat.get("title", ""),
                        "threat_id": threat.get("id", ""),
                        "severity": threat.get("severity", "LOW"),
                    })

        return all_iocs
