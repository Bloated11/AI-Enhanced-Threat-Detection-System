import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from collections import deque
import threading
from threat_detector import ThreatDetectionModel

class RealTimeTrafficAnalyzer:
    def __init__(self, window_size=100, detection_model=None):
        self.window_size = window_size
        self.traffic_buffer = deque(maxlen=window_size)
        self.alerts = deque(maxlen=1000)
        self.statistics = {
            'total_flows': 0,
            'anomalies_detected': 0,
            'normal_flows': 0,
            'threat_level': 'LOW'
        }
        self.detection_model = detection_model
        self.lock = threading.Lock()
    
    def add_traffic(self, traffic_record):
        with self.lock:
            self.traffic_buffer.append(traffic_record)
            self.statistics['total_flows'] += 1
            
            if self.detection_model:
                is_anomaly, anomaly_score = self.detection_model.predict_single(traffic_record)
                
                if is_anomaly:
                    self.statistics['anomalies_detected'] += 1
                    self._generate_alert(traffic_record, anomaly_score)
                    return True, anomaly_score
                else:
                    self.statistics['normal_flows'] += 1
                    return False, anomaly_score
            
            return None, None
    
    def _generate_alert(self, traffic_record, anomaly_score):
        alert = {
            'timestamp': datetime.now(),
            'src_ip': traffic_record.get('src_ip'),
            'dst_ip': traffic_record.get('dst_ip'),
            'src_port': traffic_record.get('src_port'),
            'dst_port': traffic_record.get('dst_port'),
            'protocol': traffic_record.get('protocol'),
            'severity': self._calculate_severity(anomaly_score),
            'anomaly_score': anomaly_score,
            'flow_rate': traffic_record.get('flow_rate'),
            'byte_count': traffic_record.get('byte_count')
        }
        
        self.alerts.append(alert)
        self._update_threat_level()
    
    def _calculate_severity(self, anomaly_score):
        if anomaly_score > 0.8:
            return 'CRITICAL'
        elif anomaly_score > 0.6:
            return 'HIGH'
        elif anomaly_score > 0.4:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def _update_threat_level(self):
        if not self.alerts:
            self.statistics['threat_level'] = 'LOW'
            return
        
        recent_alerts = list(self.alerts)[-10:]
        critical_count = sum(1 for a in recent_alerts if a['severity'] == 'CRITICAL')
        high_count = sum(1 for a in recent_alerts if a['severity'] == 'HIGH')
        
        if critical_count >= 2:
            self.statistics['threat_level'] = 'CRITICAL'
        elif critical_count >= 1 or high_count >= 3:
            self.statistics['threat_level'] = 'HIGH'
        elif high_count > 0 or len(recent_alerts) > 5:
            self.statistics['threat_level'] = 'MEDIUM'
        else:
            self.statistics['threat_level'] = 'LOW'
    
    def get_recent_alerts(self, limit=10):
        with self.lock:
            return list(reversed(list(self.alerts)))[:limit]
    
    def get_statistics(self):
        with self.lock:
            return self.statistics.copy()
    
    def get_top_malicious_ips(self, limit=5):
        with self.lock:
            if not self.alerts:
                return []
            
            ip_counts = {}
            for alert in self.alerts:
                ip = alert['src_ip']
                ip_counts[ip] = ip_counts.get(ip, 0) + 1
            
            return sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:limit]
    
    def get_timeline_data(self, minutes=60):
        with self.lock:
            now = datetime.now()
            timeline = {}
            
            for i in range(minutes):
                time_bucket = now - timedelta(minutes=i)
                time_key = time_bucket.strftime('%H:%M')
                timeline[time_key] = {'normal': 0, 'anomaly': 0}
            
            for alert in self.alerts:
                alert_time = alert['timestamp']
                if (now - alert_time).total_seconds() <= minutes * 60:
                    time_key = alert_time.strftime('%H:%M')
                    if time_key in timeline:
                        if alert['severity'] in ['CRITICAL', 'HIGH']:
                            timeline[time_key]['anomaly'] += 1
                        else:
                            timeline[time_key]['normal'] += 1
            
            return timeline
    
    def reset_statistics(self):
        with self.lock:
            self.statistics = {
                'total_flows': 0,
                'anomalies_detected': 0,
                'normal_flows': 0,
                'threat_level': 'LOW'
            }
            self.traffic_buffer.clear()
            self.alerts.clear()
