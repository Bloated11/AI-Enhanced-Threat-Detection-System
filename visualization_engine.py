import json
import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Tuple
from collections import defaultdict
import math

class EntityRelationshipGraph:
    def __init__(self):
        self.nodes: Dict[str, Dict] = {}
        self.edges: List[Dict] = []
        self.node_id_counter = 0
        
    def add_entity(self, entity_id: str, entity_type: str, properties: Dict = None) -> str:
        if entity_id not in self.nodes:
            self.nodes[entity_id] = {
                'id': entity_id,
                'type': entity_type,
                'properties': properties or {},
                'created_at': datetime.now().isoformat()
            }
        return entity_id
    
    def add_relationship(self, source_id: str, target_id: str, relation_type: str, strength: float = 1.0):
        edge = {
            'source': source_id,
            'target': target_id,
            'type': relation_type,
            'strength': strength,
            'created_at': datetime.now().isoformat()
        }
        self.edges.append(edge)
    
    def get_connected_entities(self, entity_id: str, depth: int = 2) -> Dict:
        visited = set()
        connected = defaultdict(list)
        
        def traverse(current_id: str, current_depth: int):
            if current_depth > depth or current_id in visited:
                return
            
            visited.add(current_id)
            
            for edge in self.edges:
                if edge['source'] == current_id:
                    target_id = edge['target']
                    connected[current_depth].append({
                        'node': self.nodes.get(target_id),
                        'relationship': edge['type'],
                        'strength': edge['strength']
                    })
                    traverse(target_id, current_depth + 1)
        
        traverse(entity_id, 0)
        return {
            'center_entity': self.nodes.get(entity_id),
            'connected_entities': dict(connected)
        }
    
    def detect_patterns(self) -> List[Dict]:
        patterns = []
        
        node_types = defaultdict(list)
        for node_id, node in self.nodes.items():
            node_types[node['type']].append(node_id)
        
        for node_type, nodes in node_types.items():
            if len(nodes) > 1:
                pattern = {
                    'type': f'multiple_{node_type}',
                    'count': len(nodes),
                    'nodes': nodes
                }
                patterns.append(pattern)
        
        edge_types = defaultdict(int)
        for edge in self.edges:
            edge_types[edge['type']] += 1
        
        for edge_type, count in edge_types.items():
            if count > 3:
                pattern = {
                    'type': f'high_frequency_{edge_type}',
                    'frequency': count
                }
                patterns.append(pattern)
        
        return patterns
    
    def to_json(self) -> str:
        return json.dumps({
            'nodes': list(self.nodes.values()),
            'edges': self.edges
        }, indent=2, default=str)

class KillChainVisualization:
    def __init__(self):
        self.kill_chains: Dict[str, Dict] = {}
        self.timeline_events: List[Dict] = []
        
    def create_kill_chain_timeline(self, threat_id: str, events: List[Dict]) -> Dict:
        sorted_events = sorted(events, key=lambda x: x.get('timestamp', ''))
        
        kill_chain = {
            'threat_id': threat_id,
            'timeline_id': hashlib.sha256(f"{threat_id}{datetime.now()}".encode()).hexdigest()[:16],
            'stages': [],
            'start_time': sorted_events[0].get('timestamp') if sorted_events else None,
            'end_time': sorted_events[-1].get('timestamp') if sorted_events else None,
            'total_events': len(sorted_events)
        }
        
        mitre_stages = [
            'reconnaissance',
            'weaponization',
            'delivery',
            'exploitation',
            'installation',
            'command_and_control',
            'actions_on_objectives'
        ]
        
        stage_mapping = {}
        for event in sorted_events:
            tactic = event.get('tactic', '').lower()
            matched_stage = next((s for s in mitre_stages if tactic in s), 'actions_on_objectives')
            
            if matched_stage not in stage_mapping:
                stage_mapping[matched_stage] = []
            
            stage_mapping[matched_stage].append(event)
        
        for stage in mitre_stages:
            if stage in stage_mapping:
                stage_events = stage_mapping[stage]
                kill_chain['stages'].append({
                    'stage': stage,
                    'event_count': len(stage_events),
                    'duration_minutes': self._calculate_duration(stage_events),
                    'severity': max((e.get('severity', 'medium') for e in stage_events), default='medium'),
                    'events': stage_events[:3]
                })
        
        self.kill_chains[threat_id] = kill_chain
        self.timeline_events.extend(sorted_events)
        
        return kill_chain
    
    def _calculate_duration(self, events: List[Dict]) -> float:
        if len(events) < 2:
            return 0
        
        try:
            first_time = datetime.fromisoformat(events[0].get('timestamp'))
            last_time = datetime.fromisoformat(events[-1].get('timestamp'))
            return (last_time - first_time).total_seconds() / 60
        except:
            return 0
    
    def get_timeline_animation_data(self, threat_id: str) -> Dict:
        kill_chain = self.kill_chains.get(threat_id)
        if not kill_chain:
            return {}
        
        animation_data = {
            'threat_id': threat_id,
            'frames': [],
            'duration_seconds': len(kill_chain['stages']) * 2
        }
        
        cumulative_time = 0
        for idx, stage in enumerate(kill_chain['stages']):
            frame = {
                'time': cumulative_time,
                'stage': stage['stage'],
                'active_events': stage['event_count'],
                'severity': stage['severity'],
                'nodes_engaged': idx + 1
            }
            animation_data['frames'].append(frame)
            cumulative_time += stage['duration_minutes'] / 60 if stage['duration_minutes'] > 0 else 2
        
        return animation_data

class AttackFlowVisualization:
    def __init__(self):
        self.attack_flows: Dict[str, Dict] = {}
        
    def create_attack_flow_diagram(self, attack_id: str, alert_chain: List[Dict]) -> Dict:
        flow_diagram = {
            'attack_id': attack_id,
            'flow_id': hashlib.sha256(f"{attack_id}{datetime.now()}".encode()).hexdigest()[:16],
            'nodes': [],
            'connections': [],
            'entry_points': [],
            'lateral_moves': [],
            'data_exfiltration_points': []
        }
        
        for idx, alert in enumerate(alert_chain):
            node = {
                'node_id': f"node_{idx}",
                'type': alert.get('event_type', 'unknown'),
                'source_ip': alert.get('source_ip'),
                'destination_ip': alert.get('destination_ip'),
                'severity': alert.get('severity'),
                'timestamp': alert.get('timestamp'),
                'description': alert.get('title', '')
            }
            flow_diagram['nodes'].append(node)
            
            if idx == 0:
                flow_diagram['entry_points'].append({
                    'ip': alert.get('source_ip'),
                    'timestamp': alert.get('timestamp')
                })
            
            if idx > 0:
                connection = {
                    'from_node': f"node_{idx - 1}",
                    'to_node': f"node_{idx}",
                    'type': 'progression',
                    'time_delta_seconds': self._time_delta(alert_chain[idx - 1].get('timestamp'), alert.get('timestamp'))
                }
                flow_diagram['connections'].append(connection)
            
            if 'lateral' in str(alert).lower():
                flow_diagram['lateral_moves'].append({
                    'node': f"node_{idx}",
                    'source': alert.get('source_ip'),
                    'destination': alert.get('destination_ip')
                })
            
            if 'exfil' in str(alert).lower() or 'data' in str(alert).lower():
                flow_diagram['data_exfiltration_points'].append({
                    'node': f"node_{idx}",
                    'destination': alert.get('destination_ip'),
                    'volume': alert.get('data_transferred_mb', 0)
                })
        
        self.attack_flows[attack_id] = flow_diagram
        return flow_diagram
    
    def _time_delta(self, time1_str: str, time2_str: str) -> float:
        try:
            time1 = datetime.fromisoformat(time1_str)
            time2 = datetime.fromisoformat(time2_str)
            return (time2 - time1).total_seconds()
        except:
            return 0

class ThreatLandscapeVisualization:
    def __init__(self):
        self.threat_landscape: Dict[str, Dict] = {}
        self.geospatial_data: List[Dict] = []
        
    def generate_threat_landscape(self, threats: List[Dict], dimensions: str = '3d') -> Dict:
        landscape = {
            'landscape_id': hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:16],
            'generated_at': datetime.now().isoformat(),
            'dimensions': dimensions,
            'threat_points': [],
            'clusters': [],
            'severity_heat_map': {}
        }
        
        severity_scores = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        
        for idx, threat in enumerate(threats):
            severity = threat.get('severity', 'medium')
            severity_value = severity_scores.get(severity, 2)
            
            point = {
                'id': f"threat_{idx}",
                'threat_name': threat.get('title', 'Unknown Threat'),
                'severity': severity,
                'severity_value': severity_value,
                'x': (hash(threat.get('source_ip', '')) % 100) / 100,
                'y': (hash(threat.get('destination_ip', '')) % 100) / 100,
                'z': severity_value * 10 if dimensions == '3d' else 0,
                'size': max(10, severity_value * 5),
                'color': self._severity_to_color(severity)
            }
            landscape['threat_points'].append(point)
        
        landscape['clusters'] = self._cluster_threats(landscape['threat_points'])
        landscape['severity_heat_map'] = self._generate_heat_map(threats)
        
        self.threat_landscape[landscape['landscape_id']] = landscape
        return landscape
    
    def _severity_to_color(self, severity: str) -> str:
        color_map = {
            'critical': '#FF0000',
            'high': '#FF6600',
            'medium': '#FFFF00',
            'low': '#00FF00'
        }
        return color_map.get(severity, '#808080')
    
    def _cluster_threats(self, points: List[Dict]) -> List[Dict]:
        clusters = []
        used = set()
        
        for idx, point in enumerate(points):
            if idx in used:
                continue
            
            cluster_points = [idx]
            used.add(idx)
            
            for jdx, other_point in enumerate(points[idx+1:], idx+1):
                if jdx in used:
                    continue
                
                distance = math.sqrt((point['x'] - other_point['x'])**2 + (point['y'] - other_point['y'])**2)
                if distance < 0.3:
                    cluster_points.append(jdx)
                    used.add(jdx)
            
            if len(cluster_points) > 1:
                clusters.append({
                    'cluster_id': f"cluster_{len(clusters)}",
                    'points': cluster_points,
                    'size': len(cluster_points)
                })
        
        return clusters
    
    def _generate_heat_map(self, threats: List[Dict]) -> Dict:
        heat_map = defaultdict(int)
        
        for threat in threats:
            source = threat.get('source_ip', 'unknown')[:3]
            heat_map[f"region_{source}"] += 1
        
        return dict(heat_map)
    
    def add_geospatial_threat(self, threat_id: str, latitude: float, longitude: float, 
                              severity: str, description: str = ''):
        geo_point = {
            'threat_id': threat_id,
            'latitude': latitude,
            'longitude': longitude,
            'severity': severity,
            'description': description,
            'timestamp': datetime.now().isoformat()
        }
        self.geospatial_data.append(geo_point)
    
    def get_geospatial_map(self, bounds: Dict = None) -> Dict:
        map_data = {
            'map_id': hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:16],
            'threats': self.geospatial_data,
            'total_threats': len(self.geospatial_data)
        }
        
        if bounds:
            filtered = [t for t in self.geospatial_data
                       if bounds.get('min_lat', -90) <= t['latitude'] <= bounds.get('max_lat', 90)
                       and bounds.get('min_lon', -180) <= t['longitude'] <= bounds.get('max_lon', 180)]
            map_data['filtered_threats'] = filtered
        
        return map_data

class InteractiveVisualization:
    def __init__(self):
        self.visualizations: Dict[str, Dict] = {}
        
    def create_interactive_dashboard(self, data: Dict) -> Dict:
        dashboard = {
            'dashboard_id': hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:16],
            'widgets': [],
            'filters': {},
            'created_at': datetime.now().isoformat()
        }
        
        widget_types = [
            {'type': 'alert_trend', 'title': 'Alert Trends', 'refresh_interval': 300},
            {'type': 'threat_map', 'title': 'Global Threat Map', 'refresh_interval': 600},
            {'type': 'severity_distribution', 'title': 'Severity Distribution', 'refresh_interval': 300},
            {'type': 'attack_timeline', 'title': 'Attack Timeline', 'refresh_interval': 600},
            {'type': 'entity_relationships', 'title': 'Entity Relationships', 'refresh_interval': 300}
        ]
        
        for widget_type in widget_types:
            widget = {
                'widget_id': hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:16],
                'type': widget_type['type'],
                'title': widget_type['title'],
                'data': data.get(widget_type['type'], {}),
                'refresh_interval_seconds': widget_type['refresh_interval']
            }
            dashboard['widgets'].append(widget)
        
        dashboard['filters'] = {
            'severity': ['critical', 'high', 'medium', 'low'],
            'time_range': ['1h', '24h', '7d', '30d'],
            'threat_type': []
        }
        
        self.visualizations[dashboard['dashboard_id']] = dashboard
        return dashboard
    
    def export_visualization(self, visualization_id: str, format_type: str = 'svg') -> Optional[str]:
        vis = self.visualizations.get(visualization_id)
        
        if not vis:
            return None
        
        if format_type == 'json':
            return json.dumps(vis, indent=2, default=str)
        elif format_type == 'html':
            return self._generate_html_visualization(vis)
        
        return None
    
    def _generate_html_visualization(self, vis_data: Dict) -> str:
        html = f"""
        <html>
        <head>
            <title>Advanced Threat Visualization</title>
            <style>
                body {{ font-family: Arial, sans-serif; }}
                .widget {{ margin: 20px; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }}
                .title {{ font-size: 18px; font-weight: bold; }}
            </style>
        </head>
        <body>
            <h1>Threat Detection Dashboard</h1>
            <div id="dashboard">
        """
        
        for widget in vis_data.get('widgets', []):
            html += f"""
                <div class="widget">
                    <div class="title">{widget.get('title')}</div>
                    <div class="content">{widget.get('type')}</div>
                </div>
            """
        
        html += """
            </div>
        </body>
        </html>
        """
        return html
