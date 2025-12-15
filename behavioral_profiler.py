import json
import logging
from collections import defaultdict
from datetime import datetime, timedelta
import numpy as np

logger = logging.getLogger(__name__)

class BehavioralProfile:
    def __init__(self, ip_address):
        self.ip = ip_address
        self.created_at = datetime.now()
        self.last_seen = datetime.now()
        
        self.flows_count = 0
        self.unique_dst_ips = set()
        self.unique_dst_ports = set()
        self.protocols = defaultdict(int)
        
        self.packet_sizes = []
        self.flow_rates = []
        self.durations = []
        self.entropies = []
        self.byte_counts = []
        
        self.normal_score = 0.0
        self.anomaly_count = 0
        self.is_suspicious = False
        self.threat_level = 'LOW'
    
    def add_traffic(self, traffic_record, is_anomaly=False):
        self.flows_count += 1
        self.last_seen = datetime.now()
        
        if is_anomaly:
            self.anomaly_count += 1
        
        dst_ip = traffic_record.get('dst_ip')
        dst_port = traffic_record.get('dst_port')
        protocol = traffic_record.get('protocol', 'UNKNOWN')
        
        if dst_ip:
            self.unique_dst_ips.add(dst_ip)
        if dst_port:
            self.unique_dst_ports.add(dst_port)
        
        self.protocols[protocol] += 1
        
        if traffic_record.get('packet_size'):
            self.packet_sizes.append(traffic_record['packet_size'])
        if traffic_record.get('flow_rate'):
            self.flow_rates.append(traffic_record['flow_rate'])
        if traffic_record.get('duration'):
            self.durations.append(traffic_record['duration'])
        if traffic_record.get('entropy'):
            self.entropies.append(traffic_record['entropy'])
        if traffic_record.get('byte_count'):
            self.byte_counts.append(traffic_record['byte_count'])
        
        self._update_threat_assessment()
    
    def _update_threat_assessment(self):
        if self.flows_count == 0:
            return
        
        anomaly_ratio = self.anomaly_count / self.flows_count
        self.normal_score = 1.0 - anomaly_ratio
        
        if anomaly_ratio > 0.5:
            self.is_suspicious = True
            self.threat_level = 'CRITICAL'
        elif anomaly_ratio > 0.3:
            self.is_suspicious = True
            self.threat_level = 'HIGH'
        elif anomaly_ratio > 0.15:
            self.threat_level = 'MEDIUM'
        else:
            self.threat_level = 'LOW'
            self.is_suspicious = False
    
    def get_baseline_stats(self):
        return {
            'ip': self.ip,
            'flows_count': self.flows_count,
            'unique_destinations': len(self.unique_dst_ips),
            'unique_ports': len(self.unique_dst_ports),
            'protocols': dict(self.protocols),
            'avg_packet_size': np.mean(self.packet_sizes) if self.packet_sizes else 0,
            'avg_flow_rate': np.mean(self.flow_rates) if self.flow_rates else 0,
            'avg_entropy': np.mean(self.entropies) if self.entropies else 0,
            'anomaly_ratio': self.anomaly_count / self.flows_count if self.flows_count > 0 else 0,
            'normal_score': self.normal_score,
            'threat_level': self.threat_level,
            'is_suspicious': self.is_suspicious,
            'created_at': self.created_at.isoformat(),
            'last_seen': self.last_seen.isoformat()
        }
    
    def calculate_deviation_score(self, traffic_record):
        scores = []
        
        packet_size = traffic_record.get('packet_size')
        if packet_size and self.packet_sizes:
            mean_ps = np.mean(self.packet_sizes)
            std_ps = np.std(self.packet_sizes) + 1e-6
            z_score = abs((packet_size - mean_ps) / std_ps)
            scores.append(min(z_score / 3, 1.0))
        
        flow_rate = traffic_record.get('flow_rate')
        if flow_rate and self.flow_rates:
            mean_fr = np.mean(self.flow_rates)
            std_fr = np.std(self.flow_rates) + 1e-6
            z_score = abs((flow_rate - mean_fr) / std_fr)
            scores.append(min(z_score / 3, 1.0))
        
        entropy = traffic_record.get('entropy')
        if entropy and self.entropies:
            mean_e = np.mean(self.entropies)
            std_e = np.std(self.entropies) + 1e-6
            z_score = abs((entropy - mean_e) / std_e)
            scores.append(min(z_score / 3, 1.0))
        
        return np.mean(scores) if scores else 0.0

class BehavioralProfiler:
    def __init__(self, retention_days=30):
        self.profiles = {}
        self.retention_days = retention_days
    
    def add_traffic(self, traffic_record, is_anomaly=False):
        src_ip = traffic_record.get('src_ip')
        if not src_ip:
            return
        
        if src_ip not in self.profiles:
            self.profiles[src_ip] = BehavioralProfile(src_ip)
        
        self.profiles[src_ip].add_traffic(traffic_record, is_anomaly)
    
    def get_profile(self, ip_address):
        return self.profiles.get(ip_address)
    
    def get_all_profiles(self):
        return self.profiles
    
    def get_suspicious_ips(self):
        return [profile for profile in self.profiles.values() if profile.is_suspicious]
    
    def get_profile_stats(self, ip_address):
        profile = self.get_profile(ip_address)
        if profile:
            return profile.get_baseline_stats()
        return None
    
    def calculate_behavioral_anomaly_score(self, traffic_record):
        src_ip = traffic_record.get('src_ip')
        if not src_ip or src_ip not in self.profiles:
            return 0.0
        
        profile = self.profiles[src_ip]
        if profile.flows_count < 10:
            return 0.0
        
        return profile.calculate_deviation_score(traffic_record)
    
    def cleanup_old_profiles(self):
        cutoff_date = datetime.now() - timedelta(days=self.retention_days)
        ips_to_remove = [
            ip for ip, profile in self.profiles.items()
            if profile.last_seen < cutoff_date
        ]
        
        for ip in ips_to_remove:
            del self.profiles[ip]
            logger.info(f"Removed old profile for {ip}")
        
        return len(ips_to_remove)
    
    def get_top_suspicious_ips(self, limit=10):
        suspicious = sorted(
            self.get_suspicious_ips(),
            key=lambda p: p.anomaly_count,
            reverse=True
        )
        return [p.get_baseline_stats() for p in suspicious[:limit]]
