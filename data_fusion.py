import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict
import hashlib

logger = logging.getLogger(__name__)


class NormalizedEvent:
    """Standardized event format across all sources"""

    def __init__(self, source: str, event_type: str, timestamp: datetime,
                 entity: str, details: Dict):
        self.source = source
        self.event_type = event_type
        self.timestamp = timestamp
        self.entity = entity
        self.details = details
        self.event_id = self._generate_id()

    def _generate_id(self) -> str:
        """Generate unique event ID"""
        content = f"{self.source}{self.event_type}{self.timestamp}{self.entity}"
        return hashlib.md5(content.encode()).hexdigest()

    def to_dict(self) -> Dict:
        return {
            "event_id": self.event_id,
            "source": self.source,
            "event_type": self.event_type,
            "timestamp": self.timestamp.isoformat(),
            "entity": self.entity,
            "details": self.details
        }


class EventNormalizer:
    """Converts different event formats to normalized schema"""

    @staticmethod
    def from_network_flow(flow: Dict) -> NormalizedEvent:
        """Normalize network flow"""
        return NormalizedEvent(
            source="network",
            event_type="traffic_flow",
            timestamp=datetime.fromisoformat(flow.get("timestamp", datetime.now().isoformat())),
            entity=flow.get("src_ip", "unknown"),
            details={
                "src_ip": flow.get("src_ip"),
                "dst_ip": flow.get("dst_ip"),
                "dst_port": flow.get("dst_port"),
                "bytes": flow.get("bytes"),
                "packets": flow.get("packets"),
                "anomaly_score": flow.get("anomaly_score")
            }
        )

    @staticmethod
    def from_auth_log(auth_event: Dict) -> NormalizedEvent:
        """Normalize authentication log"""
        return NormalizedEvent(
            source="authentication",
            event_type=auth_event.get("status", "login_attempt"),
            timestamp=datetime.fromisoformat(auth_event.get("timestamp", datetime.now().isoformat())),
            entity=auth_event.get("user_id", "unknown"),
            details={
                "user_id": auth_event.get("user_id"),
                "username": auth_event.get("username"),
                "source_ip": auth_event.get("source_ip"),
                "status": auth_event.get("status"),
                "protocol": auth_event.get("protocol", "unknown")
            }
        )

    @staticmethod
    def from_system_log(log_event: Dict) -> NormalizedEvent:
        """Normalize system event log"""
        return NormalizedEvent(
            source="system",
            event_type=log_event.get("event_type", "generic"),
            timestamp=datetime.fromisoformat(log_event.get("timestamp", datetime.now().isoformat())),
            entity=log_event.get("host", "unknown"),
            details={
                "host": log_event.get("host"),
                "process": log_event.get("process"),
                "action": log_event.get("action"),
                "target": log_event.get("target"),
                "result": log_event.get("result")
            }
        )

    @staticmethod
    def from_application_log(app_event: Dict) -> NormalizedEvent:
        """Normalize application log"""
        return NormalizedEvent(
            source="application",
            event_type=app_event.get("event_type", "generic"),
            timestamp=datetime.fromisoformat(app_event.get("timestamp", datetime.now().isoformat())),
            entity=app_event.get("user_id", "unknown"),
            details={
                "application": app_event.get("application"),
                "user_id": app_event.get("user_id"),
                "action": app_event.get("action"),
                "resource": app_event.get("resource"),
                "result": app_event.get("result")
            }
        )


class CrossDomainCorrelator:
    """Correlates events across network, auth, system, application domains"""

    def __init__(self, correlation_window_seconds: int = 300):
        self.events = []
        self.correlation_window = correlation_window_seconds
        self.correlations = []

    def add_event(self, event: NormalizedEvent):
        """Add event to correlation engine"""
        self.events.append(event)
        self._check_correlations(event)

    def _check_correlations(self, new_event: NormalizedEvent):
        """Check if new event correlates with existing events"""
        cutoff_time = new_event.timestamp - timedelta(seconds=self.correlation_window)

        relevant_events = [
            e for e in self.events
            if e.timestamp > cutoff_time and e.entity == new_event.entity
        ]

        for existing_event in relevant_events:
            correlation = self._detect_correlation(existing_event, new_event)
            if correlation:
                self.correlations.append(correlation)
                logger.info(f"Correlation detected: {correlation['type']}")

    def _detect_correlation(self, event1: NormalizedEvent, event2: NormalizedEvent) -> Optional[Dict]:
        """Detect correlation between two events"""

        if event1.source == "network" and event2.source == "authentication":
            return self._correlate_network_auth(event1, event2)

        elif event1.source == "authentication" and event2.source == "system":
            return self._correlate_auth_system(event1, event2)

        elif event1.source == "network" and event2.source == "system":
            return self._correlate_network_system(event1, event2)

        elif event1.source == "authentication" and event2.source == "application":
            return self._correlate_auth_application(event1, event2)

        return None

    def _correlate_network_auth(self, net_event: NormalizedEvent, auth_event: NormalizedEvent) -> Optional[Dict]:
        """Correlate network anomaly with authentication attempt"""
        net_src = net_event.details.get("src_ip")
        auth_src = auth_event.details.get("source_ip")
        auth_status = auth_event.details.get("status")

        if net_src == auth_src and auth_status == "failed_login":
            return {
                "type": "network_auth_correlation",
                "confidence": 0.95,
                "description": f"Network anomaly from {net_src} with failed auth attempt",
                "event_ids": [net_event.event_id, auth_event.event_id],
                "risk_increase": 0.15
            }

        return None

    def _correlate_auth_system(self, auth_event: NormalizedEvent, sys_event: NormalizedEvent) -> Optional[Dict]:
        """Correlate auth events with system events"""
        auth_user = auth_event.details.get("user_id")
        sys_target = sys_event.details.get("target")
        sys_action = sys_event.details.get("action", "")

        if auth_user and "privilege" in sys_action.lower() and auth_event.event_type == "login_success":
            return {
                "type": "auth_system_correlation",
                "confidence": 0.85,
                "description": f"Successful auth followed by privilege change for {auth_user}",
                "event_ids": [auth_event.event_id, sys_event.event_id],
                "risk_increase": 0.20
            }

        return None

    def _correlate_network_system(self, net_event: NormalizedEvent, sys_event: NormalizedEvent) -> Optional[Dict]:
        """Correlate network traffic with system events"""
        net_anomaly = net_event.details.get("anomaly_score", 0)
        sys_result = sys_event.details.get("result", "")

        if net_anomaly > 0.7 and sys_result == "failure":
            return {
                "type": "network_system_correlation",
                "confidence": 0.80,
                "description": "Network anomaly correlated with system failure/error",
                "event_ids": [net_event.event_id, sys_event.event_id],
                "risk_increase": 0.10
            }

        return None

    def _correlate_auth_application(self, auth_event: NormalizedEvent, app_event: NormalizedEvent) -> Optional[Dict]:
        """Correlate auth with application access"""
        auth_user = auth_event.details.get("user_id")
        app_user = app_event.details.get("user_id")
        app_action = app_event.details.get("action", "")

        if auth_user == app_user and "sensitive" in app_action.lower():
            return {
                "type": "auth_application_correlation",
                "confidence": 0.90,
                "description": f"Successful auth to sensitive resource access by {auth_user}",
                "event_ids": [auth_event.event_id, app_event.event_id],
                "risk_increase": 0.25
            }

        return None

    def get_correlated_incidents(self) -> List[Dict]:
        """Get all correlated incident chains"""
        incident_groups = defaultdict(list)

        for correlation in self.correlations:
            key = frozenset(correlation["event_ids"])
            incident_groups[key].append(correlation)

        incidents = []
        for event_ids, correlations in incident_groups.items():
            combined_risk = sum(c["risk_increase"] for c in correlations)
            incidents.append({
                "event_ids": list(event_ids),
                "correlations": correlations,
                "total_risk_increase": combined_risk,
                "incident_severity": self._calculate_incident_severity(combined_risk)
            })

        return sorted(incidents, key=lambda x: x["total_risk_increase"], reverse=True)

    def _calculate_incident_severity(self, risk_increase: float) -> str:
        """Convert risk increase to severity"""
        if risk_increase > 0.50:
            return "CRITICAL"
        elif risk_increase > 0.35:
            return "HIGH"
        elif risk_increase > 0.20:
            return "MEDIUM"
        else:
            return "LOW"

    def cleanup_old_events(self, retention_hours: int = 24):
        """Remove old events from memory"""
        cutoff = datetime.now() - timedelta(hours=retention_hours)
        self.events = [e for e in self.events if e.timestamp > cutoff]
        logger.info(f"Cleaned up events older than {retention_hours} hours")


class IncidentFusionAnalyzer:
    """Analyzes fused data to create comprehensive incidents"""

    def __init__(self):
        self.normalizer = EventNormalizer()
        self.correlator = CrossDomainCorrelator()

    def process_mixed_events(self, network_events: List[Dict],
                            auth_events: List[Dict],
                            system_events: List[Dict],
                            app_events: List[Dict]) -> List[Dict]:
        """Process all event types and return fused incidents"""

        for net_event in network_events:
            self.correlator.add_event(self.normalizer.from_network_flow(net_event))

        for auth_event in auth_events:
            self.correlator.add_event(self.normalizer.from_auth_log(auth_event))

        for sys_event in system_events:
            self.correlator.add_event(self.normalizer.from_system_log(sys_event))

        for app_event in app_events:
            self.correlator.add_event(self.normalizer.from_application_log(app_event))

        incidents = self.correlator.get_correlated_incidents()
        return incidents

    def get_fusion_summary(self) -> Dict:
        """Summary of fusion analysis"""
        return {
            "total_events": len(self.correlator.events),
            "total_correlations": len(self.correlator.correlations),
            "incidents": self.correlator.get_correlated_incidents(),
            "timestamp": datetime.now().isoformat()
        }
