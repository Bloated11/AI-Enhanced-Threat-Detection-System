import hashlib
import json
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from collections import defaultdict

class EDRIntegration:
    def __init__(self, edr_type: str, api_key: str = ''):
        self.edr_type = edr_type
        self.api_key = api_key
        self.integration_status = 'connected'
        self.last_sync = datetime.now()
        self.synced_alerts: List[Dict] = []
        self.endpoint_inventory: Dict[str, Dict] = {}
        
    def fetch_endpoint_telemetry(self) -> List[Dict]:
        telemetry_data = []
        
        endpoints = {
            'endpoint_001': 'windows_10_workstation',
            'endpoint_002': 'windows_server_2019',
            'endpoint_003': 'macos_workstation',
            'endpoint_004': 'linux_server'
        }
        
        for endpoint_id, os_type in endpoints.items():
            telemetry = {
                'endpoint_id': endpoint_id,
                'os_type': os_type,
                'timestamp': datetime.now().isoformat(),
                'process_list': self._get_sample_processes(os_type),
                'network_connections': self._get_sample_connections(),
                'registry_changes': [] if 'windows' in os_type else [],
                'file_modifications': self._get_sample_files()
            }
            telemetry_data.append(telemetry)
            self.endpoint_inventory[endpoint_id] = telemetry
        
        self.last_sync = datetime.now()
        return telemetry_data
    
    def _get_sample_processes(self, os_type: str) -> List[Dict]:
        processes = [
            {'pid': 1234, 'name': 'explorer.exe', 'user': 'admin'},
            {'pid': 5678, 'name': 'chrome.exe', 'user': 'user1'},
            {'pid': 9012, 'name': 'powershell.exe', 'user': 'admin'}
        ]
        
        if 'linux' in os_type:
            processes = [
                {'pid': 1234, 'name': 'sshd', 'user': 'root'},
                {'pid': 5678, 'name': 'apache2', 'user': 'www-data'}
            ]
        elif 'mac' in os_type:
            processes = [
                {'pid': 1234, 'name': 'Safari', 'user': 'user1'},
                {'pid': 5678, 'name': 'Terminal', 'user': 'user1'}
            ]
        
        return processes
    
    def _get_sample_connections(self) -> List[Dict]:
        return [
            {'protocol': 'tcp', 'source_ip': '192.168.1.10', 'destination_ip': '8.8.8.8', 'port': 443},
            {'protocol': 'dns', 'source_ip': '192.168.1.10', 'destination_ip': '8.8.8.8', 'port': 53}
        ]
    
    def _get_sample_files(self) -> List[Dict]:
        return [
            {'path': 'C:\\Users\\Admin\\AppData\\Local\\Temp\\file.exe', 'action': 'created'},
            {'path': 'C:\\Windows\\System32\\drivers\\etc\\hosts', 'action': 'modified'}
        ]
    
    def push_alert(self, alert: Dict) -> Dict:
        alert_with_metadata = {
            'original_alert': alert,
            'sent_to_edr': self.edr_type,
            'sent_at': datetime.now().isoformat(),
            'edr_case_id': hashlib.sha256(f"{alert.get('alert_id')}{self.edr_type}".encode()).hexdigest()[:16]
        }
        
        self.synced_alerts.append(alert_with_metadata)
        return alert_with_metadata
    
    def get_integration_status(self) -> Dict:
        return {
            'edr_type': self.edr_type,
            'status': self.integration_status,
            'last_sync': self.last_sync.isoformat(),
            'synced_alerts': len(self.synced_alerts),
            'endpoints_monitored': len(self.endpoint_inventory)
        }

class TicketingSystemIntegration:
    def __init__(self, system_type: str, api_url: str = '', api_key: str = ''):
        self.system_type = system_type
        self.api_url = api_url
        self.api_key = api_key
        self.tickets: Dict[str, Dict] = {}
        self.ticket_mapping: Dict[str, str] = {}
        
    def create_ticket(self, incident_data: Dict) -> Dict:
        ticket_id = f"{self.system_type.upper()}-{hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:8].upper()}"
        
        ticket = {
            'ticket_id': ticket_id,
            'system': self.system_type,
            'title': incident_data.get('title', 'Security Incident'),
            'description': incident_data.get('description', ''),
            'priority': self._map_severity_to_priority(incident_data.get('severity', 'medium')),
            'status': 'open',
            'created_at': datetime.now().isoformat(),
            'updated_at': datetime.now().isoformat(),
            'assignment_group': incident_data.get('assignment_group', 'Security Team'),
            'linked_alerts': incident_data.get('alert_ids', []),
            'custom_fields': {
                'threat_level': incident_data.get('severity', 'medium'),
                'incident_type': incident_data.get('incident_type', 'unknown'),
                'affected_systems': incident_data.get('affected_systems', [])
            }
        }
        
        self.tickets[ticket_id] = ticket
        return ticket
    
    def update_ticket(self, ticket_id: str, update_data: Dict) -> Dict:
        if ticket_id not in self.tickets:
            return {'status': 'error', 'message': 'Ticket not found'}
        
        ticket = self.tickets[ticket_id]
        
        if 'status' in update_data:
            ticket['status'] = update_data['status']
        if 'notes' in update_data:
            if 'notes' not in ticket:
                ticket['notes'] = []
            ticket['notes'].append({
                'text': update_data['notes'],
                'timestamp': datetime.now().isoformat()
            })
        if 'assignment_group' in update_data:
            ticket['assignment_group'] = update_data['assignment_group']
        
        ticket['updated_at'] = datetime.now().isoformat()
        
        return ticket
    
    def _map_severity_to_priority(self, severity: str) -> str:
        priority_map = {
            'critical': 'P1',
            'high': 'P2',
            'medium': 'P3',
            'low': 'P4'
        }
        return priority_map.get(severity, 'P3')
    
    def link_case_to_ticket(self, ticket_id: str, case_id: str) -> Dict:
        if ticket_id not in self.tickets:
            return {'status': 'error'}
        
        self.ticket_mapping[case_id] = ticket_id
        
        ticket = self.tickets[ticket_id]
        if 'linked_cases' not in ticket:
            ticket['linked_cases'] = []
        ticket['linked_cases'].append(case_id)
        
        return {'status': 'success', 'ticket_id': ticket_id, 'case_id': case_id}
    
    def get_ticket(self, ticket_id: str) -> Optional[Dict]:
        return self.tickets.get(ticket_id)

class ThreatFeedIntegration:
    def __init__(self, feed_name: str, feed_url: str = ''):
        self.feed_name = feed_name
        self.feed_url = feed_url
        self.cached_indicators: Dict[str, Dict] = {}
        self.last_update = datetime.now()
        self.update_frequency_hours = 24
        
    def fetch_indicators(self) -> Dict:
        indicators_data = {
            'feed_name': self.feed_name,
            'fetched_at': datetime.now().isoformat(),
            'indicators': self._generate_sample_indicators()
        }
        
        for indicator in indicators_data['indicators']:
            self.cached_indicators[indicator['value']] = indicator
        
        self.last_update = datetime.now()
        return indicators_data
    
    def _generate_sample_indicators(self) -> List[Dict]:
        return [
            {
                'value': '192.0.2.50',
                'type': 'ip',
                'threat_level': 'high',
                'source': self.feed_name,
                'description': 'Known C2 server',
                'confidence': 95
            },
            {
                'value': 'malware.example.com',
                'type': 'domain',
                'threat_level': 'critical',
                'source': self.feed_name,
                'description': 'Malware distribution domain',
                'confidence': 98
            },
            {
                'value': 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6',
                'type': 'hash',
                'threat_level': 'high',
                'source': self.feed_name,
                'description': 'Known malware hash',
                'confidence': 100
            }
        ]
    
    def match_indicator(self, value: str, indicator_type: str) -> Optional[Dict]:
        if value in self.cached_indicators:
            cached = self.cached_indicators[value]
            if cached['type'] == indicator_type:
                return cached
        
        return None
    
    def enrich_with_feed_data(self, event: Dict) -> Dict:
        enriched_event = event.copy()
        enriched_event['threat_intel'] = []
        
        if 'source_ip' in event:
            match = self.match_indicator(event['source_ip'], 'ip')
            if match:
                enriched_event['threat_intel'].append(match)
        
        if 'domain' in event:
            match = self.match_indicator(event['domain'], 'domain')
            if match:
                enriched_event['threat_intel'].append(match)
        
        return enriched_event

class IntegrationHub:
    def __init__(self):
        self.edrs: Dict[str, EDRIntegration] = {}
        self.ticketing_systems: Dict[str, TicketingSystemIntegration] = {}
        self.threat_feeds: Dict[str, ThreatFeedIntegration] = {}
        self.integration_log: List[Dict] = []
        
    def register_edr(self, edr_name: str, edr_type: str, api_key: str = '') -> EDRIntegration:
        edr = EDRIntegration(edr_type, api_key)
        self.edrs[edr_name] = edr
        self._log_action(f'EDR registered: {edr_name} ({edr_type})')
        return edr
    
    def register_ticketing_system(self, system_name: str, system_type: str, 
                                  api_url: str = '', api_key: str = '') -> TicketingSystemIntegration:
        ticketing = TicketingSystemIntegration(system_type, api_url, api_key)
        self.ticketing_systems[system_name] = ticketing
        self._log_action(f'Ticketing system registered: {system_name} ({system_type})')
        return ticketing
    
    def register_threat_feed(self, feed_name: str, feed_url: str = '') -> ThreatFeedIntegration:
        feed = ThreatFeedIntegration(feed_name, feed_url)
        self.threat_feeds[feed_name] = feed
        self._log_action(f'Threat feed registered: {feed_name}')
        return feed
    
    def sync_all_edr_telemetry(self) -> Dict:
        sync_result = {
            'timestamp': datetime.now().isoformat(),
            'edrs_synced': 0,
            'total_telemetry_points': 0,
            'results': []
        }
        
        for edr_name, edr in self.edrs.items():
            telemetry = edr.fetch_endpoint_telemetry()
            sync_result['edrs_synced'] += 1
            sync_result['total_telemetry_points'] += len(telemetry)
            sync_result['results'].append({
                'edr_name': edr_name,
                'status': 'success',
                'telemetry_points': len(telemetry)
            })
        
        return sync_result
    
    def update_all_threat_feeds(self) -> Dict:
        update_result = {
            'timestamp': datetime.now().isoformat(),
            'feeds_updated': 0,
            'total_indicators': 0,
            'results': []
        }
        
        for feed_name, feed in self.threat_feeds.items():
            indicators_data = feed.fetch_indicators()
            update_result['feeds_updated'] += 1
            update_result['total_indicators'] += len(indicators_data['indicators'])
            update_result['results'].append({
                'feed_name': feed_name,
                'status': 'success',
                'indicators': len(indicators_data['indicators'])
            })
        
        return update_result
    
    def create_ticket_from_case(self, case_data: Dict, system_name: str = None) -> Optional[Dict]:
        if not system_name and self.ticketing_systems:
            system_name = list(self.ticketing_systems.keys())[0]
        
        if system_name not in self.ticketing_systems:
            return None
        
        ticketing = self.ticketing_systems[system_name]
        
        ticket_data = {
            'title': case_data.get('title', 'Security Case'),
            'description': case_data.get('description', ''),
            'severity': case_data.get('severity', 'medium'),
            'incident_type': case_data.get('case_type', 'unknown'),
            'alert_ids': case_data.get('alert_ids', []),
            'assignment_group': 'Security Operations'
        }
        
        ticket = ticketing.create_ticket(ticket_data)
        self._log_action(f'Ticket created: {ticket["ticket_id"]} from case: {case_data.get("case_id")}')
        
        return ticket
    
    def enrich_event_with_feeds(self, event: Dict) -> Dict:
        enriched_event = event.copy()
        enriched_event['threat_intelligence'] = []
        
        for feed_name, feed in self.threat_feeds.items():
            enriched = feed.enrich_with_feed_data(event)
            if enriched.get('threat_intel'):
                enriched_event['threat_intelligence'].extend(enriched['threat_intel'])
        
        return enriched_event
    
    def _log_action(self, action: str):
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'action': action
        }
        self.integration_log.append(log_entry)
    
    def get_integration_status(self) -> Dict:
        status = {
            'timestamp': datetime.now().isoformat(),
            'edr_count': len(self.edrs),
            'ticketing_systems_count': len(self.ticketing_systems),
            'threat_feeds_count': len(self.threat_feeds),
            'edrs': {},
            'ticketing_systems': {},
            'threat_feeds': {}
        }
        
        for edr_name, edr in self.edrs.items():
            status['edrs'][edr_name] = edr.get_integration_status()
        
        for system_name, system in self.ticketing_systems.items():
            status['ticketing_systems'][system_name] = {
                'type': system.system_type,
                'tickets_created': len(system.tickets)
            }
        
        for feed_name, feed in self.threat_feeds.items():
            status['threat_feeds'][feed_name] = {
                'last_update': feed.last_update.isoformat(),
                'cached_indicators': len(feed.cached_indicators)
            }
        
        return status
    
    def export_integration_report(self, format_type: str = 'json') -> str:
        report = {
            'generated_at': datetime.now().isoformat(),
            'integration_status': self.get_integration_status(),
            'recent_actions': self.integration_log[-20:] if self.integration_log else []
        }
        
        if format_type == 'json':
            return json.dumps(report, indent=2, default=str)
        
        return ''
