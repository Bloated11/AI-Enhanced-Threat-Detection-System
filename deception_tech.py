import hashlib
import random
import string
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from collections import defaultdict

class Honeypot:
    def __init__(self, honeypot_id: str, honeypot_type: str, name: str, ip_address: str = ''):
        self.honeypot_id = honeypot_id
        self.honeypot_type = honeypot_type
        self.name = name
        self.ip_address = ip_address or self._generate_ip()
        self.created_at = datetime.now()
        self.interactions = []
        self.alerts_triggered = 0
        self.last_interaction = None
        self.status = 'active'
        
    def _generate_ip(self) -> str:
        return f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"
    
    def record_interaction(self, source_ip: str, interaction_data: Dict) -> Dict:
        interaction = {
            'interaction_id': hashlib.sha256(f"{self.honeypot_id}{datetime.now()}".encode()).hexdigest()[:16],
            'source_ip': source_ip,
            'interaction_type': interaction_data.get('type', 'unknown'),
            'data': interaction_data,
            'timestamp': datetime.now().isoformat(),
            'severity': 'high'
        }
        
        self.interactions.append(interaction)
        self.last_interaction = datetime.now()
        self.alerts_triggered += 1
        
        return interaction
    
    def to_dict(self) -> Dict:
        return {
            'honeypot_id': self.honeypot_id,
            'name': self.name,
            'type': self.honeypot_type,
            'ip_address': self.ip_address,
            'status': self.status,
            'created_at': self.created_at.isoformat(),
            'interactions_count': len(self.interactions),
            'alerts_triggered': self.alerts_triggered,
            'last_interaction': self.last_interaction.isoformat() if self.last_interaction else None
        }

class CanaryFile:
    def __init__(self, canary_id: str, filename: str, file_type: str, location: str):
        self.canary_id = canary_id
        self.filename = filename
        self.file_type = file_type
        self.location = location
        self.created_at = datetime.now()
        self.access_log = []
        self.alerts_triggered = 0
        self.status = 'active'
        
    def record_access(self, user: str, source_ip: str, action: str) -> Dict:
        access_event = {
            'event_id': hashlib.sha256(f"{self.canary_id}{datetime.now()}".encode()).hexdigest()[:16],
            'user': user,
            'source_ip': source_ip,
            'action': action,
            'timestamp': datetime.now().isoformat(),
            'severity': 'critical'
        }
        
        self.access_log.append(access_event)
        self.alerts_triggered += 1
        
        return access_event
    
    def to_dict(self) -> Dict:
        return {
            'canary_id': self.canary_id,
            'filename': self.filename,
            'type': self.file_type,
            'location': self.location,
            'created_at': self.created_at.isoformat(),
            'access_count': len(self.access_log),
            'alerts_triggered': self.alerts_triggered,
            'status': self.status
        }

class DeceptionTechnologyEngine:
    def __init__(self):
        self.honeypots: Dict[str, Honeypot] = {}
        self.canary_files: Dict[str, CanaryFile] = {}
        self.decoy_networks: List[Dict] = []
        self.fake_credentials: Dict[str, Dict] = {}
        self.deception_alerts: List[Dict] = []
        self.attacker_profiles: Dict[str, Dict] = defaultdict(dict)
        
    def create_honeypot(self, honeypot_type: str, name: str, ip_address: str = '') -> Honeypot:
        honeypot_id = hashlib.sha256(f"{name}{datetime.now()}".encode()).hexdigest()[:16]
        honeypot = Honeypot(honeypot_id, honeypot_type, name, ip_address)
        self.honeypots[honeypot_id] = honeypot
        return honeypot
    
    def create_canary_file(self, filename: str, file_type: str, location: str) -> CanaryFile:
        canary_id = hashlib.sha256(f"{filename}{location}{datetime.now()}".encode()).hexdigest()[:16]
        canary = CanaryFile(canary_id, filename, file_type, location)
        self.canary_files[canary_id] = canary
        return canary
    
    def create_decoy_network(self, network_name: str, subnet: str, host_count: int = 5) -> Dict:
        decoy_network = {
            'network_id': hashlib.sha256(f"{network_name}{datetime.now()}".encode()).hexdigest()[:16],
            'name': network_name,
            'subnet': subnet,
            'hosts': [],
            'status': 'active',
            'created_at': datetime.now().isoformat(),
            'interactions': []
        }
        
        for i in range(host_count):
            host_ip = subnet.replace('0/24', str(i + 10))
            host = {
                'host_id': f"host_{i}",
                'ip_address': host_ip,
                'hostname': f"{network_name}-host-{i}",
                'os': random.choice(['Windows Server 2019', 'Ubuntu 20.04', 'CentOS 8'])
            }
            decoy_network['hosts'].append(host)
        
        self.decoy_networks.append(decoy_network)
        return decoy_network
    
    def inject_fake_credentials(self, credential_type: str, location: str, count: int = 3) -> List[Dict]:
        fake_creds = []
        
        for i in range(count):
            username = f"admin_{random.randint(100, 999)}"
            password = ''.join(random.choices(string.ascii_letters + string.digits, k=12))
            
            cred = {
                'credential_id': hashlib.sha256(f"{username}{datetime.now()}".encode()).hexdigest()[:16],
                'username': username,
                'password': password,
                'credential_type': credential_type,
                'location': location,
                'created_at': datetime.now().isoformat(),
                'access_attempts': 0,
                'alerts_triggered': 0
            }
            
            self.fake_credentials[cred['credential_id']] = cred
            fake_creds.append(cred)
        
        return fake_creds
    
    def detect_honeypot_access(self, honeypot_id: str, source_ip: str, interaction_data: Dict) -> Dict:
        if honeypot_id not in self.honeypots:
            return {'status': 'error', 'message': 'Honeypot not found'}
        
        honeypot = self.honeypots[honeypot_id]
        interaction = honeypot.record_interaction(source_ip, interaction_data)
        
        alert = {
            'alert_id': interaction['interaction_id'],
            'alert_type': 'honeypot_access',
            'honeypot_id': honeypot_id,
            'honeypot_name': honeypot.name,
            'source_ip': source_ip,
            'interaction_type': interaction['interaction_type'],
            'timestamp': interaction['timestamp'],
            'severity': 'critical',
            'confidence': 99.5,
            'description': f'Unauthorized access attempt to honeypot: {honeypot.name}',
            'attacker_profile': self._profile_attacker(source_ip, 'honeypot_access')
        }
        
        self.deception_alerts.append(alert)
        self.attacker_profiles[source_ip]['honeypot_accesses'] += 1
        
        return alert
    
    def detect_canary_access(self, canary_id: str, user: str, source_ip: str, action: str) -> Dict:
        if canary_id not in self.canary_files:
            return {'status': 'error', 'message': 'Canary file not found'}
        
        canary = self.canary_files[canary_id]
        access_event = canary.record_access(user, source_ip, action)
        
        alert = {
            'alert_id': access_event['event_id'],
            'alert_type': 'canary_file_access',
            'canary_id': canary_id,
            'canary_filename': canary.filename,
            'user': user,
            'source_ip': source_ip,
            'action': action,
            'timestamp': access_event['timestamp'],
            'severity': 'critical',
            'confidence': 100.0,
            'description': f'Canary file {canary.filename} accessed by {user}',
            'attacker_profile': self._profile_attacker(source_ip, 'canary_access', user)
        }
        
        self.deception_alerts.append(alert)
        self.attacker_profiles[source_ip]['canary_accesses'] += 1
        self.attacker_profiles[source_ip]['accessed_users'].add(user)
        
        return alert
    
    def detect_fake_credential_usage(self, credential_id: str, source_ip: str) -> Dict:
        if credential_id not in self.fake_credentials:
            return {'status': 'error', 'message': 'Credential not found'}
        
        cred = self.fake_credentials[credential_id]
        cred['access_attempts'] += 1
        
        alert = {
            'alert_id': hashlib.sha256(f"{credential_id}{source_ip}{datetime.now()}".encode()).hexdigest()[:16],
            'alert_type': 'fake_credential_usage',
            'credential_id': credential_id,
            'username': cred['username'],
            'source_ip': source_ip,
            'timestamp': datetime.now().isoformat(),
            'severity': 'critical',
            'confidence': 100.0,
            'description': f'Fake credential {cred["username"]} used from {source_ip}',
            'attacker_profile': self._profile_attacker(source_ip, 'credential_usage')
        }
        
        self.deception_alerts.append(alert)
        cred['alerts_triggered'] += 1
        self.attacker_profiles[source_ip]['credential_attempts'] += 1
        
        return alert
    
    def _profile_attacker(self, source_ip: str, activity_type: str, user: str = None) -> Dict:
        if source_ip not in self.attacker_profiles:
            self.attacker_profiles[source_ip] = {
                'honeypot_accesses': 0,
                'canary_accesses': 0,
                'credential_attempts': 0,
                'accessed_users': set(),
                'first_seen': datetime.now(),
                'last_seen': datetime.now(),
                'sophistication_level': 'unknown'
            }
        
        profile = self.attacker_profiles[source_ip]
        profile['last_seen'] = datetime.now()
        
        total_interactions = (profile['honeypot_accesses'] + 
                              profile['canary_accesses'] + 
                              profile['credential_attempts'])
        
        if total_interactions > 5:
            profile['sophistication_level'] = 'high'
        elif total_interactions > 2:
            profile['sophistication_level'] = 'medium'
        else:
            profile['sophistication_level'] = 'low'
        
        return {
            'source_ip': source_ip,
            'total_deceptions_triggered': total_interactions,
            'sophistication_level': profile['sophistication_level'],
            'activity_timeline': [activity_type]
        }
    
    def get_honeypot_stats(self) -> Dict:
        stats = {
            'total_honeypots': len(self.honeypots),
            'active_honeypots': sum(1 for h in self.honeypots.values() if h.status == 'active'),
            'total_interactions': sum(len(h.interactions) for h in self.honeypots.values()),
            'honeypots_by_type': defaultdict(int)
        }
        
        for honeypot in self.honeypots.values():
            stats['honeypots_by_type'][honeypot.honeypot_type] += 1
        
        stats['honeypots_by_type'] = dict(stats['honeypots_by_type'])
        return stats
    
    def get_canary_stats(self) -> Dict:
        stats = {
            'total_canaries': len(self.canary_files),
            'canaries_triggered': sum(1 for c in self.canary_files.values() if c.alerts_triggered > 0),
            'total_accesses': sum(len(c.access_log) for c in self.canary_files.values()),
            'total_alerts': sum(c.alerts_triggered for c in self.canary_files.values())
        }
        return stats
    
    def get_deception_summary(self) -> Dict:
        summary = {
            'total_deception_infrastructure': len(self.honeypots) + len(self.canary_files) + len(self.decoy_networks),
            'honeypot_stats': self.get_honeypot_stats(),
            'canary_stats': self.get_canary_stats(),
            'total_alerts_triggered': len(self.deception_alerts),
            'unique_attackers': len(self.attacker_profiles),
            'recent_alerts': self.deception_alerts[-10:] if self.deception_alerts else [],
            'attacker_rankings': self._rank_attackers()
        }
        return summary
    
    def _rank_attackers(self) -> List[Dict]:
        rankings = []
        
        for attacker_ip, profile in self.attacker_profiles.items():
            total_interactions = (profile.get('honeypot_accesses', 0) + 
                                  profile.get('canary_accesses', 0) + 
                                  profile.get('credential_attempts', 0))
            
            rankings.append({
                'source_ip': attacker_ip,
                'total_interactions': total_interactions,
                'sophistication_level': profile.get('sophistication_level', 'unknown'),
                'first_seen': profile.get('first_seen'),
                'last_seen': profile.get('last_seen')
            })
        
        return sorted(rankings, key=lambda x: x['total_interactions'], reverse=True)[:10]
    
    def export_deception_alerts(self, format_type: str = 'json') -> str:
        if format_type == 'json':
            import json
            alerts_data = []
            for alert in self.deception_alerts:
                alert_copy = alert.copy()
                if 'attacker_profile' in alert_copy:
                    alert_copy['attacker_profile']['accessed_users'] = list(alert_copy['attacker_profile'].get('accessed_users', set()))
                alerts_data.append(alert_copy)
            return json.dumps(alerts_data, indent=2, default=str)
        
        return ''
    
    def get_high_value_targets(self) -> List[Dict]:
        targets = []
        
        for canary_id, canary in self.canary_files.items():
            if canary.alerts_triggered > 0:
                targets.append({
                    'target_id': canary_id,
                    'target_type': 'canary_file',
                    'name': canary.filename,
                    'location': canary.location,
                    'attempts': len(canary.access_log),
                    'severity': 'critical'
                })
        
        for honeypot_id, honeypot in self.honeypots.items():
            if honeypot.alerts_triggered > 0:
                targets.append({
                    'target_id': honeypot_id,
                    'target_type': 'honeypot',
                    'name': honeypot.name,
                    'ip_address': honeypot.ip_address,
                    'attempts': len(honeypot.interactions),
                    'severity': 'critical'
                })
        
        return sorted(targets, key=lambda x: x['attempts'], reverse=True)
