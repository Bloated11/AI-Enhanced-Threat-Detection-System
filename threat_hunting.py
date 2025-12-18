import json
import hashlib
from datetime import datetime, timedelta
from enum import Enum
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from collections import defaultdict
import re

class HuntingQueryType(Enum):
    BRUTE_FORCE = "brute_force"
    DATA_EXFILTRATION = "data_exfiltration"
    LATERAL_MOVEMENT = "lateral_movement"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    ANOMALOUS_ACTIVITY = "anomalous_activity"
    C2_COMMUNICATION = "c2_communication"

@dataclass
class HuntingQuery:
    id: str
    name: str
    description: str
    query_type: HuntingQueryType
    filters: Dict[str, Any]
    severity: str
    created_at: str
    updated_at: str
    
class Campaign:
    def __init__(self, campaign_id: str, name: str, description: str, indicators: List[Dict]):
        self.campaign_id = campaign_id
        self.name = name
        self.description = description
        self.indicators = indicators
        self.detections = []
        self.last_seen = datetime.now()
        self.prevalence = 0
        self.tactics = []
        self.techniques = []
        
    def add_detection(self, detection: Dict):
        self.detections.append(detection)
        self.last_seen = datetime.now()
        
    def to_dict(self) -> Dict:
        return {
            'campaign_id': self.campaign_id,
            'name': self.name,
            'description': self.description,
            'indicators': self.indicators,
            'detections_count': len(self.detections),
            'last_seen': self.last_seen.isoformat(),
            'prevalence': self.prevalence,
            'tactics': self.tactics,
            'techniques': self.techniques
        }

class ThreatHuntingEngine:
    def __init__(self):
        self.hunting_queries: Dict[str, HuntingQuery] = {}
        self.campaigns: Dict[str, Campaign] = {}
        self.suspicious_patterns = defaultdict(list)
        self.historical_correlations: List[Tuple] = []
        self.hunt_results: List[Dict] = []
        
    def create_hunting_query(self, name: str, description: str, query_type: HuntingQueryType,
                             filters: Dict[str, Any], severity: str) -> HuntingQuery:
        query_id = hashlib.sha256(f"{name}{datetime.now()}".encode()).hexdigest()[:16]
        query = HuntingQuery(
            id=query_id,
            name=name,
            description=description,
            query_type=query_type,
            filters=filters,
            severity=severity,
            created_at=datetime.now().isoformat(),
            updated_at=datetime.now().isoformat()
        )
        self.hunting_queries[query_id] = query
        return query
    
    def hunt_brute_force_patterns(self, events: List[Dict], threshold: int = 10) -> Dict:
        results = {
            'type': 'brute_force',
            'detections': [],
            'summary': {}
        }
        
        failed_attempts = defaultdict(list)
        
        for event in events:
            if event.get('event_type') == 'authentication' and event.get('status') == 'failed':
                source_ip = event.get('source_ip', 'unknown')
                failed_attempts[source_ip].append(event)
        
        for source_ip, attempts in failed_attempts.items():
            if len(attempts) >= threshold:
                target_users = defaultdict(int)
                for attempt in attempts:
                    user = attempt.get('user', 'unknown')
                    target_users[user] += 1
                
                detection = {
                    'threat_id': hashlib.sha256(f"{source_ip}{datetime.now()}".encode()).hexdigest()[:16],
                    'source_ip': source_ip,
                    'failed_attempts': len(attempts),
                    'target_users': dict(target_users),
                    'confidence': min(95, 50 + (len(attempts) - threshold) * 5),
                    'tactic': 'credential_access',
                    'technique': 'brute_force',
                    'timeline': [a.get('timestamp') for a in attempts[:3]]
                }
                results['detections'].append(detection)
        
        results['summary'] = {
            'total_suspicious_ips': len(results['detections']),
            'severity': 'high' if len(results['detections']) > 0 else 'low'
        }
        return results
    
    def hunt_data_exfiltration(self, events: List[Dict], volume_threshold_mb: int = 500) -> Dict:
        results = {
            'type': 'data_exfiltration',
            'detections': [],
            'summary': {}
        }
        
        network_flows = defaultdict(lambda: {'data_transferred': 0, 'destination_ips': set(), 'events': []})
        
        for event in events:
            if event.get('event_type') == 'network_flow':
                source_ip = event.get('source_ip', 'unknown')
                dest_ip = event.get('destination_ip', 'unknown')
                data_mb = event.get('data_transferred_mb', 0)
                
                network_flows[source_ip]['data_transferred'] += data_mb
                network_flows[source_ip]['destination_ips'].add(dest_ip)
                network_flows[source_ip]['events'].append(event)
        
        for source_ip, flow_data in network_flows.items():
            if flow_data['data_transferred'] >= volume_threshold_mb:
                detection = {
                    'threat_id': hashlib.sha256(f"{source_ip}{datetime.now()}".encode()).hexdigest()[:16],
                    'source_ip': source_ip,
                    'data_transferred_mb': flow_data['data_transferred'],
                    'unique_destinations': len(flow_data['destination_ips']),
                    'destination_ips': list(flow_data['destination_ips'])[:10],
                    'confidence': min(98, 60 + flow_data['data_transferred'] / volume_threshold_mb * 10),
                    'tactic': 'exfiltration',
                    'technique': 'data_exfiltration'
                }
                results['detections'].append(detection)
        
        results['summary'] = {
            'suspicious_sources': len(results['detections']),
            'total_data_transferred_mb': sum(f['data_transferred'] for f in network_flows.values())
        }
        return results
    
    def hunt_lateral_movement(self, events: List[Dict], threshold: int = 5) -> Dict:
        results = {
            'type': 'lateral_movement',
            'detections': [],
            'summary': {}
        }
        
        host_access = defaultdict(lambda: {'accessed_hosts': set(), 'events': []})
        
        for event in events:
            if event.get('event_type') == 'host_access':
                source_host = event.get('source_host', 'unknown')
                dest_host = event.get('destination_host', 'unknown')
                
                host_access[source_host]['accessed_hosts'].add(dest_host)
                host_access[source_host]['events'].append(event)
        
        for source_host, access_data in host_access.items():
            if len(access_data['accessed_hosts']) >= threshold:
                detection = {
                    'threat_id': hashlib.sha256(f"{source_host}{datetime.now()}".encode()).hexdigest()[:16],
                    'source_host': source_host,
                    'accessed_hosts_count': len(access_data['accessed_hosts']),
                    'accessed_hosts': list(access_data['accessed_hosts'])[:15],
                    'confidence': min(92, 60 + len(access_data['accessed_hosts']) * 3),
                    'tactic': 'lateral_movement',
                    'technique': 'remote_execution'
                }
                results['detections'].append(detection)
        
        results['summary'] = {
            'suspicious_hosts': len(results['detections']),
            'severity': 'critical' if len(results['detections']) > 0 else 'low'
        }
        return results
    
    def hunt_persistence_mechanisms(self, events: List[Dict]) -> Dict:
        results = {
            'type': 'persistence',
            'detections': [],
            'summary': {}
        }
        
        persistence_indicators = {
            'scheduled_task': r'(schtasks|task\s*scheduler)',
            'registry_modification': r'(reg\s*add|regedit)',
            'service_creation': r'(sc\s*create|services\.msc)',
            'startup_folder': r'(startup|\\appdata\\roaming)',
            'cron_job': r'(crontab|cron)',
            'kernel_module': r'(insmod|modprobe)'
        }
        
        for event in events:
            if event.get('event_type') in ['process_execution', 'file_modification']:
                for indicator_type, pattern in persistence_indicators.items():
                    command = event.get('command', '').lower()
                    if re.search(pattern, command):
                        detection = {
                            'threat_id': hashlib.sha256(f"{event.get('host')}{datetime.now()}".encode()).hexdigest()[:16],
                            'host': event.get('host'),
                            'indicator_type': indicator_type,
                            'command': command[:100],
                            'confidence': 85,
                            'tactic': 'persistence',
                            'technique': indicator_type,
                            'timestamp': event.get('timestamp')
                        }
                        results['detections'].append(detection)
        
        results['summary'] = {
            'persistence_mechanisms_found': len(results['detections'])
        }
        return results
    
    def hunt_c2_communication(self, events: List[Dict], suspicious_domains: List[str] = None) -> Dict:
        results = {
            'type': 'c2_communication',
            'detections': [],
            'summary': {}
        }
        
        if suspicious_domains is None:
            suspicious_domains = []
        
        c2_patterns = {
            'dns_tunneling': r'(\.xyz|\.top|\.ru|\.cc)$',
            'high_entropy': r'^[a-z]{10,}\.com$',
            'beaconing': r'(beacon|c2|command)',
            'dga': r'^[a-z]{16,}\.com$'
        }
        
        for event in events:
            if event.get('event_type') in ['dns_query', 'http_request']:
                domain = event.get('domain', '').lower()
                
                for c2_type, pattern in c2_patterns.items():
                    if re.search(pattern, domain):
                        detection = {
                            'threat_id': hashlib.sha256(f"{domain}{datetime.now()}".encode()).hexdigest()[:16],
                            'domain': domain,
                            'c2_type': c2_type,
                            'source_ip': event.get('source_ip'),
                            'confidence': 75,
                            'tactic': 'command_and_control',
                            'technique': 'dns_communication'
                        }
                        results['detections'].append(detection)
        
        for domain in suspicious_domains:
            for event in events:
                if event.get('domain', '').lower() == domain.lower():
                    detection = {
                        'threat_id': hashlib.sha256(f"{domain}{datetime.now()}".encode()).hexdigest()[:16],
                        'domain': domain,
                        'c2_type': 'known_c2',
                        'source_ip': event.get('source_ip'),
                        'confidence': 98,
                        'tactic': 'command_and_control',
                        'technique': 'c2_communication'
                    }
                    results['detections'].append(detection)
        
        results['summary'] = {
            'c2_domains_detected': len(set(d['domain'] for d in results['detections']))
        }
        return results
    
    def create_campaign(self, name: str, description: str, indicators: List[Dict]) -> Campaign:
        campaign_id = hashlib.sha256(f"{name}{datetime.now()}".encode()).hexdigest()[:16]
        campaign = Campaign(campaign_id, name, description, indicators)
        self.campaigns[campaign_id] = campaign
        return campaign
    
    def track_campaign(self, campaign_id: str, detection: Dict) -> bool:
        if campaign_id not in self.campaigns:
            return False
        
        campaign = self.campaigns[campaign_id]
        campaign.add_detection(detection)
        
        indicators_matched = 0
        for indicator in campaign.indicators:
            if self._match_indicator(indicator, detection):
                indicators_matched += 1
        
        campaign.prevalence = len(campaign.detections)
        return True
    
    def _match_indicator(self, indicator: Dict, detection: Dict) -> bool:
        indicator_type = indicator.get('type')
        indicator_value = indicator.get('value')
        
        if indicator_type == 'ip':
            return detection.get('source_ip') == indicator_value or detection.get('destination_ip') == indicator_value
        elif indicator_type == 'domain':
            return indicator_value in detection.get('domain', '').lower()
        elif indicator_type == 'hash':
            return detection.get('file_hash') == indicator_value
        elif indicator_type == 'pattern':
            return re.search(indicator_value, str(detection))
        
        return False
    
    def correlate_historical_patterns(self, events: List[Dict], lookback_days: int = 30) -> List[Dict]:
        correlations = []
        cutoff_date = datetime.now() - timedelta(days=lookback_days)
        
        event_patterns = defaultdict(list)
        for event in events:
            try:
                event_time = datetime.fromisoformat(event.get('timestamp', datetime.now().isoformat()))
                if event_time >= cutoff_date:
                    pattern_key = f"{event.get('source_ip')}_{event.get('event_type')}"
                    event_patterns[pattern_key].append(event)
            except:
                pass
        
        for pattern_key, pattern_events in event_patterns.items():
            if len(pattern_events) >= 3:
                source_ip, event_type = pattern_key.split('_')
                correlation = {
                    'pattern': pattern_key,
                    'frequency': len(pattern_events),
                    'event_type': event_type,
                    'source_ip': source_ip,
                    'first_seen': pattern_events[0].get('timestamp'),
                    'last_seen': pattern_events[-1].get('timestamp'),
                    'severity': 'medium' if len(pattern_events) < 10 else 'high'
                }
                correlations.append(correlation)
        
        self.historical_correlations.extend(correlations)
        return correlations
    
    def run_comprehensive_hunt(self, events: List[Dict], hunt_profile: str = 'default') -> Dict:
        hunt_result = {
            'hunt_id': hashlib.sha256(f"{datetime.now()}".encode()).hexdigest()[:16],
            'timestamp': datetime.now().isoformat(),
            'profile': hunt_profile,
            'results': {}
        }
        
        if hunt_profile in ['default', 'all']:
            hunt_result['results']['brute_force'] = self.hunt_brute_force_patterns(events)
            hunt_result['results']['data_exfiltration'] = self.hunt_data_exfiltration(events)
            hunt_result['results']['lateral_movement'] = self.hunt_lateral_movement(events)
            hunt_result['results']['persistence'] = self.hunt_persistence_mechanisms(events)
            hunt_result['results']['c2_communication'] = self.hunt_c2_communication(events)
        
        correlations = self.correlate_historical_patterns(events)
        hunt_result['results']['historical_correlations'] = correlations
        
        total_detections = sum(len(r.get('detections', [])) for r in hunt_result['results'].values() if isinstance(r, dict))
        hunt_result['summary'] = {
            'total_detections': total_detections,
            'hunt_duration_seconds': 0,
            'severity': 'critical' if total_detections > 10 else ('high' if total_detections > 5 else 'medium')
        }
        
        self.hunt_results.append(hunt_result)
        return hunt_result
    
    def get_hunt_history(self, limit: int = 10) -> List[Dict]:
        return self.hunt_results[-limit:]
    
    def export_hunt_results(self, hunt_id: str, format_type: str = 'json') -> Optional[str]:
        hunt = next((h for h in self.hunt_results if h.get('hunt_id') == hunt_id), None)
        
        if not hunt:
            return None
        
        if format_type == 'json':
            return json.dumps(hunt, indent=2, default=str)
        
        return None
