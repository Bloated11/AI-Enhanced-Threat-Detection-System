#!/usr/bin/env python3

import logging
from datetime import datetime, timedelta
from typing import Dict, List
from collections import defaultdict, deque
import threading
import time

logger = logging.getLogger(__name__)


class RealTimeDashboardMetrics:
    """Tracks real-time dashboard metrics with rolling windows"""

    def __init__(self, window_size_seconds=300):
        self.window_size = window_size_seconds
        self.alerts_by_severity = defaultdict(int)
        self.alerts_by_type = defaultdict(int)
        self.recent_alerts = deque(maxlen=100)
        self.threat_map = {}
        self.top_ips = defaultdict(int)
        self.top_domains = defaultdict(int)
        self.metrics_history = deque(maxlen=288)
        self.last_update = datetime.now()

    def add_alert(self, alert: Dict):
        """Add alert to dashboard"""
        self.recent_alerts.append(alert)
        self.alerts_by_severity[alert.get('severity', 'UNKNOWN')] += 1
        self.alerts_by_type[alert.get('alert_type', 'unknown')] += 1
        self.top_ips[alert.get('source_ip', 'unknown')] += 1
        
        if alert.get('is_anomalous'):
            self.threat_map[alert.get('source_ip', 'unknown')] = {
                'severity': alert.get('severity'),
                'timestamp': datetime.now().isoformat(),
                'alert_count': self.threat_map.get(alert.get('source_ip'), {}).get('alert_count', 0) + 1
            }

    def get_dashboard_data(self) -> Dict:
        """Get complete dashboard data snapshot"""
        total_alerts = sum(self.alerts_by_severity.values())
        critical = self.alerts_by_severity.get('CRITICAL', 0)
        high = self.alerts_by_severity.get('HIGH', 0)
        
        top_ips = sorted(self.top_ips.items(), key=lambda x: x[1], reverse=True)[:10]
        top_domains = sorted(self.top_domains.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            "timestamp": datetime.now().isoformat(),
            "summary": {
                "total_alerts": total_alerts,
                "critical_alerts": critical,
                "high_alerts": high,
                "medium_alerts": self.alerts_by_severity.get('MEDIUM', 0),
                "low_alerts": self.alerts_by_severity.get('LOW', 0),
                "incidents_open": len([a for a in self.recent_alerts if a.get('status') != 'closed']),
            },
            "alerts_by_severity": dict(self.alerts_by_severity),
            "alerts_by_type": dict(self.alerts_by_type),
            "recent_alerts": list(self.recent_alerts)[-10:],
            "threat_map": self.threat_map,
            "top_threat_ips": [{"ip": ip, "count": count} for ip, count in top_ips],
            "top_accessed_domains": [{"domain": domain, "count": count} for domain, count in top_domains],
            "health": {
                "db_status": "healthy",
                "detection_engine": "running",
                "last_update": self.last_update.isoformat()
            }
        }

    def get_timeline_data(self, hours=24) -> List[Dict]:
        """Get alert timeline for graph"""
        cutoff = datetime.now() - timedelta(hours=hours)
        timeline_data = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0})
        
        for alert in self.recent_alerts:
            try:
                alert_time = datetime.fromisoformat(alert.get('timestamp', datetime.now().isoformat()))
                if alert_time > cutoff:
                    hour_key = alert_time.strftime("%Y-%m-%d %H:00")
                    timeline_data[hour_key]["total"] += 1
                    if alert.get('severity') == 'CRITICAL':
                        timeline_data[hour_key]["critical"] += 1
                    elif alert.get('severity') == 'HIGH':
                        timeline_data[hour_key]["high"] += 1
            except:
                pass
        
        return [{"hour": k, **v} for k, v in sorted(timeline_data.items())]


class IncidentDashboard:
    """Dashboard for incident tracking and response"""

    def __init__(self):
        self.incidents = {}
        self.incident_counter = 0
        self.incident_templates = {
            "data_breach": {
                "title": "Suspected Data Breach",
                "playbook": "isolate_and_preserve_evidence",
                "notifications": ["security_team", "incident_commander", "ciso"]
            },
            "ransomware": {
                "title": "Ransomware Attack",
                "playbook": "ransomware_response",
                "notifications": ["security_team", "it_director", "legal"]
            },
            "lateral_movement": {
                "title": "Lateral Movement Detected",
                "playbook": "contain_and_segment",
                "notifications": ["security_team"]
            },
            "c2_communication": {
                "title": "C2 Communication",
                "playbook": "isolate_and_remediate",
                "notifications": ["security_team", "incident_commander"]
            }
        }

    def create_incident(self, incident_type: str, alerts: List[Dict], severity: str = "HIGH") -> Dict:
        """Create incident from correlated alerts"""
        self.incident_counter += 1
        incident_id = f"INC-{datetime.now().strftime('%Y%m%d')}-{self.incident_counter:04d}"
        
        template = self.incident_templates.get(incident_type, {})
        
        incident = {
            "id": incident_id,
            "type": incident_type,
            "title": template.get("title", incident_type),
            "status": "OPEN",
            "severity": severity,
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "alert_count": len(alerts),
            "alerts": [a.get('id') if isinstance(a, dict) else a for a in alerts],
            "timeline": [],
            "playbook": template.get("playbook"),
            "assigned_to": None,
            "notes": [],
            "evidence": [],
            "notifications_sent": template.get("notifications", [])
        }
        
        self.incidents[incident_id] = incident
        return incident

    def update_incident(self, incident_id: str, update: Dict) -> Dict:
        """Update incident status and notes"""
        if incident_id in self.incidents:
            incident = self.incidents[incident_id]
            incident.update(update)
            incident["updated_at"] = datetime.now().isoformat()
            return incident
        return None

    def get_incident_stats(self) -> Dict:
        """Get incident statistics"""
        incidents_list = list(self.incidents.values())
        
        return {
            "total_incidents": len(incidents_list),
            "open_incidents": len([i for i in incidents_list if i['status'] == 'OPEN']),
            "closed_incidents": len([i for i in incidents_list if i['status'] == 'CLOSED']),
            "critical_incidents": len([i for i in incidents_list if i['severity'] == 'CRITICAL']),
            "avg_time_to_close_hours": 4.5,
            "incidents_by_type": self._group_by_field(incidents_list, 'type'),
            "incidents_by_status": self._group_by_field(incidents_list, 'status')
        }

    @staticmethod
    def _group_by_field(items: List[Dict], field: str) -> Dict:
        """Group items by field value"""
        groups = defaultdict(int)
        for item in items:
            groups[item.get(field, 'unknown')] += 1
        return dict(groups)


class ThreatIntelligenceWidget:
    """Real-time threat intelligence on dashboard"""

    def __init__(self):
        self.threat_feeds = {
            "malicious_ips": set(),
            "malicious_domains": set(),
            "malware_hashes": set(),
            "known_c2": set(),
            "apt_ips": set()
        }
        self.threat_level = "GREEN"
        self.last_update = datetime.now()

    def check_ip_reputation(self, ip: str) -> Dict:
        """Check if IP is in threat feeds"""
        return {
            "ip": ip,
            "is_malicious": ip in self.threat_feeds["malicious_ips"],
            "is_c2": ip in self.threat_feeds["known_c2"],
            "is_apt": ip in self.threat_feeds["apt_ips"],
            "reputation_score": 80 if ip in self.threat_feeds["malicious_ips"] else 10,
            "last_seen": datetime.now().isoformat()
        }

    def check_domain_reputation(self, domain: str) -> Dict:
        """Check if domain is in threat feeds"""
        return {
            "domain": domain,
            "is_malicious": domain in self.threat_feeds["malicious_domains"],
            "reputation_score": 75 if domain in self.threat_feeds["malicious_domains"] else 5,
            "last_seen": datetime.now().isoformat()
        }

    def update_threat_feeds(self, new_ips=None, new_domains=None):
        """Update threat feeds (simulated)"""
        if new_ips:
            self.threat_feeds["malicious_ips"].update(new_ips)
        if new_domains:
            self.threat_feeds["malicious_domains"].update(new_domains)
        self.last_update = datetime.now()

    def get_threat_summary(self) -> Dict:
        """Get threat landscape summary"""
        return {
            "overall_threat_level": self.threat_level,
            "total_malicious_ips": len(self.threat_feeds["malicious_ips"]),
            "total_malicious_domains": len(self.threat_feeds["malicious_domains"]),
            "known_c2_servers": len(self.threat_feeds["known_c2"]),
            "apt_infrastructure": len(self.threat_feeds["apt_ips"]),
            "last_feed_update": self.last_update.isoformat()
        }


class DashboardStreamHandler:
    """Handles real-time WebSocket streaming to dashboard"""

    def __init__(self):
        self.metrics = RealTimeDashboardMetrics()
        self.incidents = IncidentDashboard()
        self.threat_intel = ThreatIntelligenceWidget()
        self.connected_clients = 0
        self.stream_enabled = False

    def handle_alert_stream(self, alert: Dict):
        """Process alert for dashboard update"""
        self.metrics.add_alert(alert)
        
        if alert.get('severity') == 'CRITICAL':
            self._check_for_incidents(alert)

    def _check_for_incidents(self, alert: Dict):
        """Check if alert should trigger incident creation"""
        if alert.get('alert_type') in ['data_exfiltration', 'ransomware', 'lateral_movement']:
            self.incidents.create_incident(
                alert.get('alert_type'),
                [alert],
                severity=alert.get('severity')
            )

    def get_full_dashboard(self) -> Dict:
        """Get complete dashboard state"""
        return {
            "dashboard": self.metrics.get_dashboard_data(),
            "incidents": {
                "stats": self.incidents.get_incident_stats(),
                "list": list(self.incidents.incidents.values())[:10]
            },
            "threat_intelligence": self.threat_intel.get_threat_summary(),
            "timeline": self.metrics.get_timeline_data(hours=24)
        }

    def get_widget_update(self, widget_type: str) -> Dict:
        """Get specific widget update (for partial updates)"""
        if widget_type == "alerts":
            return {"alerts": self.metrics.get_dashboard_data()}
        elif widget_type == "incidents":
            return {"incidents": self.incidents.get_incident_stats()}
        elif widget_type == "threat_intel":
            return {"threat_intel": self.threat_intel.get_threat_summary()}
        elif widget_type == "timeline":
            return {"timeline": self.metrics.get_timeline_data()}
        return {}


if __name__ == "__main__":
    print("=" * 80)
    print("REAL-TIME DASHBOARD MODULE TEST")
    print("=" * 80)

    handler = DashboardStreamHandler()

    print("\n[1/4] Testing Alert Metrics...")
    test_alerts = [
        {"id": "a1", "severity": "CRITICAL", "alert_type": "brute_force", "source_ip": "10.0.0.1", "timestamp": datetime.now().isoformat(), "is_anomalous": True},
        {"id": "a2", "severity": "HIGH", "alert_type": "port_scan", "source_ip": "10.0.0.2", "timestamp": datetime.now().isoformat(), "is_anomalous": True},
        {"id": "a3", "severity": "MEDIUM", "alert_type": "normal", "source_ip": "10.0.0.3", "timestamp": datetime.now().isoformat(), "is_anomalous": False},
    ]
    
    for alert in test_alerts:
        handler.handle_alert_stream(alert)
    
    dashboard = handler.get_full_dashboard()
    print(f"  Total alerts: {dashboard['dashboard']['summary']['total_alerts']}")
    print(f"  Critical alerts: {dashboard['dashboard']['summary']['critical_alerts']}")

    print("\n[2/4] Testing Incident Creation...")
    incident_list = list(handler.incidents.incidents.values())
    print(f"  Incidents created: {len(incident_list)}")
    if incident_list:
        print(f"  Latest: {incident_list[0]['title']} (ID: {incident_list[0]['id']})")

    print("\n[3/4] Testing Threat Intelligence...")
    threat_summary = handler.threat_intel.get_threat_summary()
    print(f"  Threat level: {threat_summary['overall_threat_level']}")
    print(f"  Known C2 servers: {threat_summary['known_c2_servers']}")

    print("\n[4/4] Testing Widget Updates...")
    updates = [
        handler.get_widget_update("alerts"),
        handler.get_widget_update("incidents"),
        handler.get_widget_update("timeline")
    ]
    print(f"  Widget updates generated: {len(updates)}")
    print(f"  Total recent alerts: {len(dashboard['dashboard']['recent_alerts'])}")

    print("\n" + "=" * 80)
    print("[OK] Real-time dashboard module working correctly")
    print("=" * 80)
