import logging
from datetime import datetime, timedelta
from collections import defaultdict
from uuid import uuid4

logger = logging.getLogger(__name__)

class Incident:
    def __init__(self, incident_id=None):
        self.id = incident_id or str(uuid4())
        self.created_at = datetime.now()
        self.last_updated = datetime.now()
        self.alerts = []
        self.src_ips = set()
        self.dst_ips = set()
        self.attack_types = set()
        self.severity = 'LOW'
        self.status = 'OPEN'
        self.notes = []
    
    def add_alert(self, alert):
        self.alerts.append(alert)
        self.last_updated = datetime.now()
        
        if isinstance(alert, dict):
            if alert.get('src_ip'):
                self.src_ips.add(alert['src_ip'])
            if alert.get('dst_ip'):
                self.dst_ips.add(alert['dst_ip'])
            if alert.get('alert_type'):
                self.attack_types.add(alert['alert_type'])
            severity = alert.get('severity', 'LOW')
        else:
            if alert.src_ip:
                self.src_ips.add(alert.src_ip)
            if alert.dst_ip:
                self.dst_ips.add(alert.dst_ip)
            if alert.alert_type:
                self.attack_types.add(alert.alert_type.value)
            severity = alert.severity.name
        
        self._update_severity(severity)
    
    def _update_severity(self, new_severity):
        severity_order = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}
        current_level = severity_order.get(self.severity, 0)
        new_level = severity_order.get(new_severity, 0)
        
        if new_level > current_level:
            self.severity = new_severity
    
    def close(self, note=''):
        self.status = 'CLOSED'
        self.last_updated = datetime.now()
        if note:
            self.notes.append({'timestamp': datetime.now().isoformat(), 'text': note})
    
    def to_dict(self):
        return {
            'id': self.id,
            'created_at': self.created_at.isoformat(),
            'last_updated': self.last_updated.isoformat(),
            'alert_count': len(self.alerts),
            'src_ips': list(self.src_ips),
            'dst_ips': list(self.dst_ips),
            'attack_types': list(self.attack_types),
            'severity': self.severity,
            'status': self.status,
            'notes': self.notes
        }

class AlertCorrelator:
    def __init__(self, time_window_seconds=300):
        self.time_window = timedelta(seconds=time_window_seconds)
        self.incidents = {}
        self.open_incidents = {}
        self.closed_incidents = {}
    
    def correlate_alert(self, alert):
        src_ip = alert.get('src_ip') if isinstance(alert, dict) else alert.src_ip
        dst_ip = alert.get('dst_ip') if isinstance(alert, dict) else alert.dst_ip
        
        matching_incident = self._find_matching_incident(src_ip, dst_ip)
        
        if matching_incident:
            matching_incident.add_alert(alert)
            logger.info(f"Alert correlated to incident {matching_incident.id}")
            return matching_incident
        else:
            new_incident = Incident()
            new_incident.add_alert(alert)
            self.incidents[new_incident.id] = new_incident
            self.open_incidents[new_incident.id] = new_incident
            logger.info(f"Created new incident {new_incident.id}")
            return new_incident
    
    def _find_matching_incident(self, src_ip, dst_ip):
        current_time = datetime.now()
        
        for incident_id, incident in list(self.open_incidents.items()):
            time_diff = current_time - incident.last_updated
            
            if time_diff > self.time_window:
                self.open_incidents.pop(incident_id)
                incident.status = 'AUTO_CLOSED'
                self.closed_incidents[incident_id] = incident
                continue
            
            if src_ip in incident.src_ips and dst_ip in incident.dst_ips:
                return incident
            
            if src_ip in incident.src_ips or dst_ip in incident.dst_ips:
                return incident
        
        return None
    
    def get_incident(self, incident_id):
        return self.incidents.get(incident_id)
    
    def get_open_incidents(self):
        return list(self.open_incidents.values())
    
    def get_all_incidents(self):
        return list(self.incidents.values())
    
    def close_incident(self, incident_id, note=''):
        incident = self.incidents.get(incident_id)
        if incident:
            incident.close(note)
            if incident_id in self.open_incidents:
                del self.open_incidents[incident_id]
            self.closed_incidents[incident_id] = incident
            return True
        return False
    
    def get_critical_incidents(self):
        return [
            incident for incident in self.open_incidents.values()
            if incident.severity == 'CRITICAL'
        ]
    
    def get_incident_by_ip(self, ip_address):
        matching_incidents = []
        for incident in self.open_incidents.values():
            if ip_address in incident.src_ips or ip_address in incident.dst_ips:
                matching_incidents.append(incident)
        return matching_incidents
    
    def cleanup_old_incidents(self, retention_days=30):
        cutoff_date = datetime.now() - timedelta(days=retention_days)
        incidents_to_remove = [
            incident_id for incident_id, incident in self.closed_incidents.items()
            if incident.last_updated < cutoff_date
        ]
        
        for incident_id in incidents_to_remove:
            del self.closed_incidents[incident_id]
            if incident_id in self.incidents:
                del self.incidents[incident_id]
        
        logger.info(f"Cleaned up {len(incidents_to_remove)} old incidents")
        return len(incidents_to_remove)
