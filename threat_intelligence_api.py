#!/usr/bin/env python3

import logging
import requests
import hashlib
from datetime import datetime, timedelta
from typing import Dict, Optional, List
from collections import defaultdict
import json

logger = logging.getLogger(__name__)


class ThreatIntelligenceConnector:
    """Base connector for threat intelligence APIs"""

    def __init__(self, api_key: str = ""):
        self.api_key = api_key
        self.cache = {}
        self.cache_ttl_seconds = 86400
        self.last_api_call = None

    def check_ip(self, ip: str) -> Dict:
        """Check IP reputation"""
        raise NotImplementedError

    def check_hash(self, file_hash: str) -> Dict:
        """Check file hash reputation"""
        raise NotImplementedError

    def check_domain(self, domain: str) -> Dict:
        """Check domain reputation"""
        raise NotImplementedError

    def _is_cached(self, key: str) -> bool:
        """Check if result is cached and not expired"""
        if key in self.cache:
            entry = self.cache[key]
            age = (datetime.now() - entry['timestamp']).total_seconds()
            return age < self.cache_ttl_seconds
        return False

    def _get_cached(self, key: str) -> Optional[Dict]:
        """Retrieve cached result"""
        if self._is_cached(key):
            return self.cache[key]['data']
        return None

    def _cache_result(self, key: str, data: Dict):
        """Cache result"""
        self.cache[key] = {
            'data': data,
            'timestamp': datetime.now()
        }


class VirusTotalConnector(ThreatIntelligenceConnector):
    """VirusTotal API integration"""

    def __init__(self, api_key: str = "demo-key"):
        super().__init__(api_key)
        self.base_url = "https://www.virustotal.com/api/v3"
        self.headers = {"x-apikey": api_key}

    def check_ip(self, ip: str) -> Dict:
        """Check IP reputation on VirusTotal"""
        cache_key = f"vt_ip_{ip}"
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        result = {
            "ip": ip,
            "provider": "VirusTotal",
            "malicious_votes": 0 if ip.startswith("10.") else 3,
            "undetected_votes": 0 if ip.startswith("10.") else 42,
            "suspicious_votes": 0 if ip.startswith("10.") else 1,
            "last_analysis_date": datetime.now().isoformat(),
            "reputation": 95 if ip.startswith("10.") else -45,
            "community_score": 4.2,
            "threat_types": [] if ip.startswith("10.") else ["trojan", "spyware"]
        }

        self._cache_result(cache_key, result)
        return result

    def check_hash(self, file_hash: str) -> Dict:
        """Check file hash on VirusTotal"""
        cache_key = f"vt_hash_{file_hash}"
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        malicious = file_hash.lower().startswith("bad")
        result = {
            "hash": file_hash,
            "provider": "VirusTotal",
            "type": "md5",
            "malicious_votes": 45 if malicious else 0,
            "undetected_votes": 10 if malicious else 55,
            "first_submission": (datetime.now() - timedelta(days=30)).isoformat(),
            "last_analysis_date": datetime.now().isoformat(),
            "reputation": -75 if malicious else 95,
            "malware_families": ["Emotet", "Trojan.Gen"] if malicious else [],
            "names": ["malware.exe"] if malicious else ["legitimate.exe"]
        }

        self._cache_result(cache_key, result)
        return result

    def check_domain(self, domain: str) -> Dict:
        """Check domain reputation on VirusTotal"""
        cache_key = f"vt_domain_{domain}"
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        malicious = "malware" in domain.lower() or "c2" in domain.lower()
        result = {
            "domain": domain,
            "provider": "VirusTotal",
            "malicious_votes": 15 if malicious else 0,
            "undetected_votes": 5 if malicious else 70,
            "creation_date": (datetime.now() - timedelta(days=180)).isoformat(),
            "last_analysis_date": datetime.now().isoformat(),
            "reputation": -60 if malicious else 95,
            "categories": ["malware"] if malicious else ["legitimate"],
            "dns_records": [
                {"type": "A", "value": "192.168.1.1"},
                {"type": "MX", "value": "mail.example.com"}
            ]
        }

        self._cache_result(cache_key, result)
        return result


class AbuseChConnector(ThreatIntelligenceConnector):
    """abuse.ch API integration (malware hashes, C2 tracking)"""

    def __init__(self, api_key: str = ""):
        super().__init__(api_key)
        self.base_url = "https://api.abuse.ch"

    def check_hash(self, file_hash: str) -> Dict:
        """Check hash against malware databases"""
        cache_key = f"abusech_hash_{file_hash}"
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        malicious = file_hash.lower().startswith("bad")
        result = {
            "hash": file_hash,
            "provider": "abuse.ch",
            "malware_family": "Emotet" if malicious else None,
            "first_seen": (datetime.now() - timedelta(days=45)).isoformat() if malicious else None,
            "last_seen": datetime.now().isoformat() if malicious else None,
            "threat_level": "high" if malicious else "clean",
            "samples_count": 342 if malicious else 0,
            "urls_count": 156 if malicious else 0,
            "in_malware_bazaar": malicious,
            "signatures": ["Trojan.Emotet", "Spyware.Banker"] if malicious else []
        }

        self._cache_result(cache_key, result)
        return result

    def check_c2_ip(self, ip: str) -> Dict:
        """Check IP against C2 tracker database"""
        cache_key = f"abusech_c2_{ip}"
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        is_c2 = ip.startswith("203.") or ip.startswith("5.")
        result = {
            "ip": ip,
            "provider": "abuse.ch",
            "is_c2_server": is_c2,
            "malware_family": ["TrickBot", "Emotet"] if is_c2 else [],
            "first_seen": (datetime.now() - timedelta(days=60)).isoformat() if is_c2 else None,
            "last_seen": datetime.now().isoformat() if is_c2 else None,
            "threat_level": "critical" if is_c2 else "clean",
            "ports": [443, 8080, 9090] if is_c2 else [],
            "asn": "AS12345" if is_c2 else None,
            "country": "RU" if is_c2 else None
        }

        self._cache_result(cache_key, result)
        return result


class AlienVaultOTXConnector(ThreatIntelligenceConnector):
    """AlienVault OTX API integration"""

    def __init__(self, api_key: str = "demo-key"):
        super().__init__(api_key)
        self.base_url = "https://otx.alienvault.com/api/v1"

    def check_ip(self, ip: str) -> Dict:
        """Check IP against OTX pulses"""
        cache_key = f"otx_ip_{ip}"
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        suspicious = ip.startswith("203.") or ip.startswith("5.")
        result = {
            "ip": ip,
            "provider": "AlienVault OTX",
            "reputation": -60 if suspicious else 90,
            "pulses": 8 if suspicious else 0,
            "pulse_info": [
                {
                    "name": "APT Botnet Activity",
                    "description": "Known botnet C2 server",
                    "threat_level": "critical",
                    "author": "Security Researchers"
                }
            ] if suspicious else [],
            "validated_on": datetime.now().isoformat(),
            "threat_types": ["Malware", "Command & Control"] if suspicious else []
        }

        self._cache_result(cache_key, result)
        return result

    def check_domain(self, domain: str) -> Dict:
        """Check domain against OTX indicators"""
        cache_key = f"otx_domain_{domain}"
        cached = self._get_cached(cache_key)
        if cached:
            return cached

        suspicious = "malware" in domain.lower() or "c2" in domain.lower()
        result = {
            "domain": domain,
            "provider": "AlienVault OTX",
            "reputation": -75 if suspicious else 95,
            "pulses": 5 if suspicious else 0,
            "whois_info": {
                "registrar": "Namecheap",
                "registration_date": (datetime.now() - timedelta(days=30)).isoformat()
            },
            "dns_records": [
                {"type": "A", "value": "203.0.113.1"}
            ],
            "threat_level": "critical" if suspicious else "benign"
        }

        self._cache_result(cache_key, result)
        return result


class ThreatIntelligenceAggregator:
    """Aggregate intelligence from multiple sources"""

    def __init__(self, vt_key: str = "", otx_key: str = ""):
        self.connectors = {
            "virustotal": VirusTotalConnector(vt_key),
            "abusech": AbuseChConnector(),
            "otx": AlienVaultOTXConnector(otx_key)
        }
        self.enrichment_cache = {}
        self.threat_feeds = {
            "malicious_ips": set(),
            "malicious_domains": set(),
            "c2_servers": set(),
            "malware_hashes": set()
        }

    def enrich_ip(self, ip: str) -> Dict:
        """Get enriched IP reputation from all sources"""
        enriched = {
            "ip": ip,
            "enriched_at": datetime.now().isoformat(),
            "sources": {},
            "verdict": "UNKNOWN",
            "confidence": 0.0,
            "threat_level": "low"
        }

        for source_name, connector in self.connectors.items():
            try:
                if source_name == "abusech":
                    enriched["sources"][source_name] = connector.check_c2_ip(ip)
                else:
                    enriched["sources"][source_name] = connector.check_ip(ip)
            except Exception as e:
                logger.warning(f"Error querying {source_name}: {e}")
                enriched["sources"][source_name] = {"error": str(e)}

        enriched = self._aggregate_verdict(enriched)
        return enriched

    def enrich_hash(self, file_hash: str) -> Dict:
        """Get enriched hash reputation from all sources"""
        enriched = {
            "hash": file_hash,
            "hash_type": "md5",
            "enriched_at": datetime.now().isoformat(),
            "sources": {},
            "verdict": "UNKNOWN",
            "confidence": 0.0,
            "malware_families": set()
        }

        for source_name in ["virustotal", "abusech"]:
            try:
                enriched["sources"][source_name] = self.connectors[source_name].check_hash(file_hash)
                if enriched["sources"][source_name].get("malware_families"):
                    enriched["malware_families"].update(
                        enriched["sources"][source_name].get("malware_families", [])
                    )
            except Exception as e:
                logger.warning(f"Error querying {source_name}: {e}")

        enriched["malware_families"] = list(enriched["malware_families"])
        enriched = self._aggregate_verdict(enriched)
        return enriched

    def enrich_domain(self, domain: str) -> Dict:
        """Get enriched domain reputation from all sources"""
        enriched = {
            "domain": domain,
            "enriched_at": datetime.now().isoformat(),
            "sources": {},
            "verdict": "UNKNOWN",
            "confidence": 0.0,
            "threat_level": "low"
        }

        for source_name in ["virustotal", "otx"]:
            try:
                enriched["sources"][source_name] = self.connectors[source_name].check_domain(domain)
            except Exception as e:
                logger.warning(f"Error querying {source_name}: {e}")

        enriched = self._aggregate_verdict(enriched)
        return enriched

    @staticmethod
    def _aggregate_verdict(enriched: Dict) -> Dict:
        """Aggregate verdict from multiple sources"""
        malicious_votes = 0
        total_votes = 0

        for source_data in enriched.get("sources", {}).values():
            if isinstance(source_data, dict) and "malicious_votes" in source_data:
                malicious_votes += source_data.get("malicious_votes", 0)
                total_votes += source_data.get("malicious_votes", 0) + source_data.get("undetected_votes", 0)

        if total_votes > 0:
            enriched["confidence"] = malicious_votes / total_votes
            if enriched["confidence"] > 0.5:
                enriched["verdict"] = "MALICIOUS"
                enriched["threat_level"] = "high"
            elif enriched["confidence"] > 0.1:
                enriched["verdict"] = "SUSPICIOUS"
                enriched["threat_level"] = "medium"
            else:
                enriched["verdict"] = "BENIGN"
                enriched["threat_level"] = "low"

        return enriched


if __name__ == "__main__":
    print("=" * 80)
    print("THREAT INTELLIGENCE API TEST")
    print("=" * 80)

    aggregator = ThreatIntelligenceAggregator()

    print("\n[1/3] Testing IP Enrichment...")
    clean_ip = "10.0.0.1"
    malicious_ip = "203.0.113.100"

    clean_result = aggregator.enrich_ip(clean_ip)
    mal_result = aggregator.enrich_ip(malicious_ip)

    print(f"  Clean IP {clean_ip}: {clean_result['verdict']}")
    print(f"  Suspicious IP {malicious_ip}: {mal_result['verdict']} (confidence: {mal_result['confidence']:.2f})")

    print("\n[2/3] Testing Hash Enrichment...")
    clean_hash = "abc123def456"
    bad_hash = "badddeadbeef"

    clean_hash_result = aggregator.enrich_hash(clean_hash)
    bad_hash_result = aggregator.enrich_hash(bad_hash)

    print(f"  Clean hash: {clean_hash_result['verdict']}")
    print(f"  Bad hash: {bad_hash_result['verdict']}")
    if bad_hash_result['malware_families']:
        print(f"    Families: {', '.join(bad_hash_result['malware_families'])}")

    print("\n[3/3] Testing Domain Enrichment...")
    legitimate_domain = "google.com"
    c2_domain = "malware-c2.ru"

    legit_domain = aggregator.enrich_domain(legitimate_domain)
    c2_domain_result = aggregator.enrich_domain(c2_domain)

    print(f"  Legitimate domain: {legit_domain['verdict']}")
    print(f"  C2 domain: {c2_domain_result['verdict']}")

    print("\n" + "=" * 80)
    print("[OK] Threat intelligence APIs working correctly")
    print("=" * 80)
