import json
from datetime import datetime
from enum import Enum
from collections import deque
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AlertSeverity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

class AlertType(Enum):
    PORT_SCAN = "Port Scan"
    DDOS_ATTACK = "DDoS Attack"
    DATA_EXFILTRATION = "Data Exfiltration"
    BRUTE_FORCE = "Brute Force"
    ANOMALOUS_TRAFFIC = "Anomalous Traffic"
    UNKNOWN = "Unknown"

class Alert:
    def __init__(self, alert_type, severity, src_ip, dst_ip, description, anomaly_score=0):
        self.id = datetime.now().strftime('%Y%m%d%H%M%S%f')
        self.timestamp = datetime.now()
        self.alert_type = alert_type
        self.severity = severity
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.description = description
        self.anomaly_score = anomaly_score
        self.status = 'NEW'
        self.acknowledged = False
        self.notes = []
    
    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'alert_type': self.alert_type.value,
            'severity': self.severity.name,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'description': self.description,
            'anomaly_score': round(self.anomaly_score, 3),
            'status': self.status,
            'acknowledged': self.acknowledged,
            'notes': self.notes
        }
    
    def acknowledge(self, note=''):
        self.acknowledged = True
        self.status = 'ACKNOWLEDGED'
        if note:
            self.notes.append({'timestamp': datetime.now().isoformat(), 'text': note})
    
    def add_note(self, note):
        self.notes.append({'timestamp': datetime.now().isoformat(), 'text': note})

class AlertSystem:
    def __init__(self, max_alerts=5000):
        self.alerts = deque(maxlen=max_alerts)
        self.alert_rules = []
        self.callbacks = []
        self.severity_thresholds = {
            AlertSeverity.LOW: 0.3,
            AlertSeverity.MEDIUM: 0.5,
            AlertSeverity.HIGH: 0.7,
            AlertSeverity.CRITICAL: 0.85
        }
    
    def add_rule(self, rule_func):
        self.alert_rules.append(rule_func)
    
    def register_callback(self, callback_func):
        self.callbacks.append(callback_func)
    
    def create_alert(self, alert_type, src_ip, dst_ip, description, anomaly_score=0):
        severity = self._determine_severity(anomaly_score)
        alert = Alert(alert_type, severity, src_ip, dst_ip, description, anomaly_score)
        self.alerts.append(alert)
        logger.info(f"Alert created: {alert.alert_type.value} - {severity.name} - {src_ip} -> {dst_ip}")
        
        for callback in self.callbacks:
            try:
                callback(alert)
            except Exception as e:
                logger.error(f"Error in alert callback: {e}")
        
        return alert
    
    def _determine_severity(self, anomaly_score):
        if anomaly_score >= self.severity_thresholds[AlertSeverity.CRITICAL]:
            return AlertSeverity.CRITICAL
        elif anomaly_score >= self.severity_thresholds[AlertSeverity.HIGH]:
            return AlertSeverity.HIGH
        elif anomaly_score >= self.severity_thresholds[AlertSeverity.MEDIUM]:
            return AlertSeverity.MEDIUM
        else:
            return AlertSeverity.LOW
    
    def get_recent_alerts(self, limit=50):
        return [alert.to_dict() for alert in list(reversed(list(self.alerts)))[:limit]]
    
    def get_alerts_by_severity(self, severity):
        return [alert.to_dict() for alert in self.alerts if alert.severity == severity]
    
    def get_alerts_by_ip(self, ip_address):
        return [alert.to_dict() for alert in self.alerts if alert.src_ip == ip_address or alert.dst_ip == ip_address]
    
    def get_alerts_by_type(self, alert_type):
        return [alert.to_dict() for alert in self.alerts if alert.alert_type == alert_type]
    
    def acknowledge_alert(self, alert_id, note=''):
        for alert in self.alerts:
            if alert.id == alert_id:
                alert.acknowledge(note)
                return True
        return False
    
    def get_alert_statistics(self):
        if not self.alerts:
            return {
                'total_alerts': 0,
                'by_severity': {},
                'by_type': {},
                'acknowledged': 0
            }
        
        by_severity = {}
        by_type = {}
        acknowledged = 0
        
        for alert in self.alerts:
            by_severity[alert.severity.name] = by_severity.get(alert.severity.name, 0) + 1
            by_type[alert.alert_type.value] = by_type.get(alert.alert_type.value, 0) + 1
            if alert.acknowledged:
                acknowledged += 1
        
        return {
            'total_alerts': len(self.alerts),
            'by_severity': by_severity,
            'by_type': by_type,
            'acknowledged': acknowledged,
            'unacknowledged': len(self.alerts) - acknowledged
        }
    
    def export_alerts(self, filepath):
        alerts_data = [alert.to_dict() for alert in self.alerts]
        with open(filepath, 'w') as f:
            json.dump(alerts_data, f, indent=2)
    
    def clear_alerts(self):
        self.alerts.clear()
