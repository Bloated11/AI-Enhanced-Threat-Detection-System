import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

@dataclass
class SystemConfig:
    system_type: str
    host: str
    port: int
    credentials: Dict[str, str]
    ssl_verify: bool = True

class AWSConnector:
    def __init__(self, config: SystemConfig):
        self.config = config
        self.access_key = config.credentials.get('access_key')
        self.secret_key = config.credentials.get('secret_key')
        self.region = config.credentials.get('region', 'us-east-1')
        self.connected = False
        
        try:
            import boto3
            self.session = boto3.Session(
                aws_access_key_id=self.access_key,
                aws_secret_access_key=self.secret_key,
                region_name=self.region
            )
            self.connected = True
        except:
            pass
    
    def get_ec2_instances(self) -> List[Dict]:
        if not self.connected:
            return []
        
        instances = []
        try:
            ec2 = self.session.resource('ec2')
            for instance in ec2.instances.all():
                instances.append({
                    'instance_id': instance.id,
                    'instance_type': instance.instance_type,
                    'state': instance.state['Name'],
                    'private_ip': instance.private_ip_address,
                    'public_ip': instance.public_ip_address
                })
        except Exception as e:
            print(f"Error fetching EC2 instances: {e}")
        
        return instances
    
    def get_security_groups(self) -> List[Dict]:
        if not self.connected:
            return []
        
        groups = []
        try:
            ec2 = self.session.resource('ec2')
            for sg in ec2.security_groups.all():
                groups.append({
                    'group_id': sg.id,
                    'group_name': sg.group_name,
                    'description': sg.description,
                    'inbound_rules': [r for r in sg.ip_permissions],
                    'outbound_rules': [r for r in sg.ip_permissions_egress]
                })
        except Exception as e:
            print(f"Error fetching security groups: {e}")
        
        return groups
    
    def get_cloudtrail_events(self, hours: int = 24) -> List[Dict]:
        if not self.connected:
            return []
        
        events = []
        try:
            cloudtrail = self.session.client('cloudtrail')
            response = cloudtrail.lookup_events(MaxResults=50)
            
            for event in response.get('Events', []):
                events.append({
                    'event_id': event.get('EventId'),
                    'event_name': event.get('EventName'),
                    'event_time': event.get('EventTime').isoformat() if event.get('EventTime') else None,
                    'username': event.get('Username'),
                    'source_ip': event.get('CloudTrailEvent')
                })
        except Exception as e:
            print(f"Error fetching CloudTrail events: {e}")
        
        return events

class AzureConnector:
    def __init__(self, config: SystemConfig):
        self.config = config
        self.subscription_id = config.credentials.get('subscription_id')
        self.client_id = config.credentials.get('client_id')
        self.client_secret = config.credentials.get('client_secret')
        self.tenant_id = config.credentials.get('tenant_id')
        self.connected = False
        
        try:
            from azure.identity import ClientSecretCredential
            self.credential = ClientSecretCredential(
                tenant_id=self.tenant_id,
                client_id=self.client_id,
                client_secret=self.client_secret
            )
            self.connected = True
        except:
            pass
    
    def get_virtual_machines(self) -> List[Dict]:
        if not self.connected:
            return []
        
        vms = []
        try:
            from azure.mgmt.compute import ComputeManagementClient
            
            client = ComputeManagementClient(self.credential, self.subscription_id)
            
            for vm in client.virtual_machines.list_all():
                vms.append({
                    'vm_id': vm.id,
                    'vm_name': vm.name,
                    'location': vm.location,
                    'vm_size': vm.hardware_profile.vm_size if vm.hardware_profile else None
                })
        except Exception as e:
            print(f"Error fetching Azure VMs: {e}")
        
        return vms
    
    def get_network_security_groups(self) -> List[Dict]:
        if not self.connected:
            return []
        
        nsgs = []
        try:
            from azure.mgmt.network import NetworkManagementClient
            
            client = NetworkManagementClient(self.credential, self.subscription_id)
            
            for nsg in client.network_security_groups.list_all():
                nsgs.append({
                    'nsg_id': nsg.id,
                    'nsg_name': nsg.name,
                    'location': nsg.location,
                    'security_rules': len(nsg.security_rules) if nsg.security_rules else 0
                })
        except Exception as e:
            print(f"Error fetching NSGs: {e}")
        
        return nsgs
    
    def get_activity_logs(self, hours: int = 24) -> List[Dict]:
        if not self.connected:
            return []
        
        logs = []
        try:
            from azure.mgmt.monitor import MonitorManagementClient
            
            client = MonitorManagementClient(self.credential, self.subscription_id)
            
            events = client.activity_logs.list()
            for event in list(events)[:50]:
                logs.append({
                    'event_id': event.event_data_id,
                    'operation_name': event.operation_name.value,
                    'event_timestamp': event.event_timestamp.isoformat(),
                    'caller': event.caller,
                    'resource_type': event.resource_type
                })
        except Exception as e:
            print(f"Error fetching activity logs: {e}")
        
        return logs

class OnPremiseConnector:
    def __init__(self, config: SystemConfig):
        self.config = config
        self.base_url = f"https://{config.host}:{config.port}"
        self.api_key = config.credentials.get('api_key')
        self.connected = False
    
    def test_connection(self) -> bool:
        try:
            import requests
            response = requests.get(
                f"{self.base_url}/api/health",
                headers={'Authorization': f'Bearer {self.api_key}'},
                verify=self.config.ssl_verify,
                timeout=10
            )
            self.connected = response.status_code == 200
            return self.connected
        except Exception as e:
            print(f"Connection test failed: {e}")
            return False
    
    def get_hosts(self) -> List[Dict]:
        if not self.connected:
            return []
        
        try:
            import requests
            response = requests.get(
                f"{self.base_url}/api/hosts",
                headers={'Authorization': f'Bearer {self.api_key}'},
                verify=self.config.ssl_verify
            )
            
            if response.status_code == 200:
                return response.json().get('hosts', [])
        except Exception as e:
            print(f"Error fetching hosts: {e}")
        
        return []
    
    def get_events(self, hours: int = 24) -> List[Dict]:
        if not self.connected:
            return []
        
        try:
            import requests
            response = requests.get(
                f"{self.base_url}/api/events",
                params={'hours': hours, 'limit': 100},
                headers={'Authorization': f'Bearer {self.api_key}'},
                verify=self.config.ssl_verify
            )
            
            if response.status_code == 200:
                return response.json().get('events', [])
        except Exception as e:
            print(f"Error fetching events: {e}")
        
        return []

class UnifiedInfrastructureManager:
    def __init__(self):
        self.connectors: Dict[str, Any] = {}
        self.inventory: Dict[str, List[Dict]] = {
            'compute_resources': [],
            'network_resources': [],
            'security_resources': [],
            'events': []
        }
    
    def register_connector(self, name: str, config: SystemConfig) -> bool:
        try:
            if config.system_type == 'aws':
                self.connectors[name] = AWSConnector(config)
            elif config.system_type == 'azure':
                self.connectors[name] = AzureConnector(config)
            elif config.system_type == 'on-premise':
                self.connectors[name] = OnPremiseConnector(config)
            
            return True
        except Exception as e:
            print(f"Failed to register connector: {e}")
            return False
    
    def sync_infrastructure(self) -> Dict[str, int]:
        results = {'compute': 0, 'network': 0, 'security': 0, 'events': 0}
        
        for name, connector in self.connectors.items():
            try:
                if isinstance(connector, AWSConnector):
                    instances = connector.get_ec2_instances()
                    self.inventory['compute_resources'].extend(instances)
                    results['compute'] += len(instances)
                    
                    sgs = connector.get_security_groups()
                    self.inventory['security_resources'].extend(sgs)
                    results['security'] += len(sgs)
                    
                    events = connector.get_cloudtrail_events()
                    self.inventory['events'].extend(events)
                    results['events'] += len(events)
                
                elif isinstance(connector, AzureConnector):
                    vms = connector.get_virtual_machines()
                    self.inventory['compute_resources'].extend(vms)
                    results['compute'] += len(vms)
                    
                    nsgs = connector.get_network_security_groups()
                    self.inventory['network_resources'].extend(nsgs)
                    results['network'] += len(nsgs)
                    
                    logs = connector.get_activity_logs()
                    self.inventory['events'].extend(logs)
                    results['events'] += len(logs)
                
                elif isinstance(connector, OnPremiseConnector):
                    hosts = connector.get_hosts()
                    self.inventory['compute_resources'].extend(hosts)
                    results['compute'] += len(hosts)
                    
                    events = connector.get_events()
                    self.inventory['events'].extend(events)
                    results['events'] += len(events)
            
            except Exception as e:
                print(f"Error syncing {name}: {e}")
        
        return results
    
    def get_all_compute_resources(self) -> List[Dict]:
        return self.inventory['compute_resources']
    
    def get_all_events(self, limit: int = 1000) -> List[Dict]:
        return self.inventory['events'][-limit:]
    
    def get_infrastructure_summary(self) -> Dict:
        return {
            'total_compute_resources': len(self.inventory['compute_resources']),
            'total_network_resources': len(self.inventory['network_resources']),
            'total_security_resources': len(self.inventory['security_resources']),
            'total_events': len(self.inventory['events']),
            'connectors_registered': len(self.connectors),
            'last_sync': datetime.now().isoformat()
        }
