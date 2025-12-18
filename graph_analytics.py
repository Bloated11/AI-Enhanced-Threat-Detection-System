import hashlib
import json
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Set, Tuple
from collections import defaultdict

class ThreatGraph:
    def __init__(self):
        self.nodes: Dict[str, Dict] = {}
        self.edges: List[Dict] = []
        self.attack_chains: List[Dict] = []
        self.risk_propagation: Dict[str, float] = defaultdict(float)
        
    def add_node(self, node_id: str, node_type: str, properties: Dict = None) -> str:
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                'id': node_id,
                'type': node_type,
                'properties': properties or {},
                'risk_score': 0.0,
                'connected_nodes': [],
                'created_at': datetime.now().isoformat()
            }
        return node_id
    
    def add_edge(self, source_id: str, target_id: str, relationship_type: str, 
                weight: float = 1.0, properties: Dict = None) -> Dict:
        edge = {
            'edge_id': hashlib.sha256(f"{source_id}{target_id}{datetime.now()}".encode()).hexdigest()[:16],
            'source': source_id,
            'target': target_id,
            'relationship': relationship_type,
            'weight': weight,
            'properties': properties or {},
            'created_at': datetime.now().isoformat()
        }
        self.edges.append(edge)
        
        if source_id in self.nodes:
            if target_id not in self.nodes[source_id]['connected_nodes']:
                self.nodes[source_id]['connected_nodes'].append(target_id)
        
        if target_id in self.nodes:
            if source_id not in self.nodes[target_id]['connected_nodes']:
                self.nodes[target_id]['connected_nodes'].append(source_id)
        
        return edge
    
    def detect_lateral_movement_chain(self, source_node: str, depth: int = 3) -> List[Dict]:
        chains = []
        visited = set()
        
        def traverse_chain(current_node: str, current_depth: int, path: List[str]):
            if current_depth > depth or current_node in visited:
                return
            
            visited.add(current_node)
            path.append(current_node)
            
            if len(path) > 2:
                chains.append({
                    'chain_id': hashlib.sha256(str(path).encode()).hexdigest()[:16],
                    'nodes': path.copy(),
                    'length': len(path),
                    'risk_level': self._calculate_chain_risk(path)
                })
            
            for edge in self.edges:
                if edge['source'] == current_node and edge['relationship'] in ['lateral_movement', 'compromised']:
                    traverse_chain(edge['target'], current_depth + 1, path.copy())
        
        traverse_chain(source_node, 0, [])
        return chains
    
    def detect_attack_propagation(self, initial_node: str) -> Dict:
        propagation = {
            'initial_node': initial_node,
            'propagation_depth': 0,
            'affected_nodes': {0: [initial_node]},
            'propagation_path': []
        }
        
        current_level = {initial_node}
        next_level = set()
        level = 1
        
        while level <= 5 and current_level:
            affected_nodes = []
            
            for node in current_level:
                for edge in self.edges:
                    if edge['source'] == node and edge['weight'] > 0.5:
                        target = edge['target']
                        if target not in current_level:
                            next_level.add(target)
                            affected_nodes.append(target)
                            
                            propagation['propagation_path'].append({
                                'from': node,
                                'to': target,
                                'relationship': edge['relationship'],
                                'level': level
                            })
            
            if affected_nodes:
                propagation['affected_nodes'][level] = affected_nodes
            
            current_level = next_level
            next_level = set()
            level += 1
        
        propagation['propagation_depth'] = level - 1
        propagation['total_affected'] = sum(len(nodes) for nodes in propagation['affected_nodes'].values())
        
        return propagation
    
    def identify_critical_assets(self, threshold: float = 0.7) -> List[Dict]:
        critical_assets = []
        
        for node_id, node in self.nodes.items():
            criticality_score = self._calculate_asset_criticality(node_id)
            
            if criticality_score >= threshold:
                critical_assets.append({
                    'node_id': node_id,
                    'type': node['type'],
                    'criticality_score': criticality_score,
                    'connected_count': len(node['connected_nodes']),
                    'properties': node['properties']
                })
        
        return sorted(critical_assets, key=lambda x: x['criticality_score'], reverse=True)
    
    def propagate_risk(self, source_node: str, initial_risk: float = 100.0):
        self.risk_propagation[source_node] = initial_risk
        visited = set()
        
        def propagate(current_node: str, current_risk: float, depth: int):
            if depth > 3 or current_node in visited:
                return
            
            visited.add(current_node)
            
            for edge in self.edges:
                if edge['source'] == current_node:
                    target = edge['target']
                    propagated_risk = current_risk * edge['weight'] * (1 - depth * 0.1)
                    
                    if target not in self.risk_propagation or propagated_risk > self.risk_propagation[target]:
                        self.risk_propagation[target] = propagated_risk
                        self.nodes[target]['risk_score'] = propagated_risk
                    
                    propagate(target, propagated_risk, depth + 1)
        
        propagate(source_node, initial_risk, 0)
    
    def _calculate_chain_risk(self, node_chain: List[str]) -> str:
        avg_risk = sum(self.nodes.get(n, {}).get('risk_score', 0) for n in node_chain) / len(node_chain)
        
        if avg_risk >= 75:
            return 'critical'
        elif avg_risk >= 50:
            return 'high'
        else:
            return 'medium'
    
    def _calculate_asset_criticality(self, node_id: str) -> float:
        node = self.nodes.get(node_id, {})
        
        node_type_weight = {
            'domain_controller': 0.9,
            'file_server': 0.8,
            'database': 0.85,
            'exchange_server': 0.8,
            'endpoint': 0.4,
            'network_device': 0.7
        }
        
        base_score = node_type_weight.get(node.get('type', 'endpoint'), 0.5)
        
        connection_count = len(node.get('connected_nodes', []))
        connection_score = min(0.3, connection_count * 0.05)
        
        risk_score = node.get('risk_score', 0) / 100
        risk_score = min(0.2, risk_score * 0.2)
        
        criticality = base_score + connection_score + risk_score
        return min(1.0, criticality)
    
    def get_threat_paths(self, source: str, target: str) -> List[List[str]]:
        paths = []
        
        def find_paths(current: str, destination: str, path: List[str], visited: Set[str]):
            if current == destination:
                paths.append(path.copy())
                return
            
            if len(path) > 5:
                return
            
            visited.add(current)
            
            for edge in self.edges:
                if edge['source'] == current and edge['target'] not in visited:
                    path.append(edge['target'])
                    find_paths(edge['target'], destination, path, visited.copy())
                    path.pop()
        
        find_paths(source, target, [source], set())
        return paths
    
    def get_graph_statistics(self) -> Dict:
        stats = {
            'total_nodes': len(self.nodes),
            'total_edges': len(self.edges),
            'nodes_by_type': defaultdict(int),
            'relationships_by_type': defaultdict(int),
            'average_connections': 0,
            'highest_risk_node': None,
            'highest_risk_score': 0
        }
        
        for node in self.nodes.values():
            stats['nodes_by_type'][node['type']] += 1
            
            if node['risk_score'] > stats['highest_risk_score']:
                stats['highest_risk_score'] = node['risk_score']
                stats['highest_risk_node'] = node['id']
        
        for edge in self.edges:
            stats['relationships_by_type'][edge['relationship']] += 1
        
        if self.nodes:
            total_connections = sum(len(n['connected_nodes']) for n in self.nodes.values())
            stats['average_connections'] = total_connections / len(self.nodes)
        
        stats['nodes_by_type'] = dict(stats['nodes_by_type'])
        stats['relationships_by_type'] = dict(stats['relationships_by_type'])
        
        return stats
    
    def export_graph(self, format_type: str = 'json') -> str:
        graph_data = {
            'nodes': list(self.nodes.values()),
            'edges': self.edges,
            'statistics': self.get_graph_statistics()
        }
        
        if format_type == 'json':
            return json.dumps(graph_data, indent=2, default=str)
        
        return ''

class RelationshipAnalyzer:
    def __init__(self, graph: ThreatGraph):
        self.graph = graph
        self.relationship_patterns: List[Dict] = []
        
    def find_communication_patterns(self) -> List[Dict]:
        patterns = []
        communication_edges = [e for e in self.graph.edges if e['relationship'] == 'communicates_with']
        
        source_targets = defaultdict(set)
        for edge in communication_edges:
            source_targets[edge['source']].add(edge['target'])
        
        for source, targets in source_targets.items():
            if len(targets) > 3:
                pattern = {
                    'pattern_id': hashlib.sha256(f"{source}{len(targets)}".encode()).hexdigest()[:16],
                    'type': 'high_frequency_communication',
                    'source': source,
                    'target_count': len(targets),
                    'targets': list(targets),
                    'severity': 'high' if len(targets) > 10 else 'medium'
                }
                patterns.append(pattern)
        
        return patterns
    
    def detect_reconnaissance_patterns(self) -> List[Dict]:
        patterns = []
        
        for node_id, node in self.graph.nodes.items():
            if node['type'] == 'endpoint':
                outbound_edges = [e for e in self.graph.edges if e['source'] == node_id]
                unique_targets = len(set(e['target'] for e in outbound_edges))
                
                if unique_targets > 5:
                    pattern = {
                        'pattern_id': hashlib.sha256(f"{node_id}reconnaissance".encode()).hexdigest()[:16],
                        'type': 'reconnaissance_scan',
                        'source_node': node_id,
                        'targets_scanned': unique_targets,
                        'severity': 'high'
                    }
                    patterns.append(pattern)
        
        return patterns
    
    def analyze_convergence_points(self) -> List[Dict]:
        convergence_points = []
        
        incoming_edges = defaultdict(list)
        for edge in self.graph.edges:
            incoming_edges[edge['target']].append(edge['source'])
        
        for target, sources in incoming_edges.items():
            if len(sources) > 3:
                convergence = {
                    'convergence_id': hashlib.sha256(f"{target}convergence".encode()).hexdigest()[:16],
                    'target_node': target,
                    'source_count': len(sources),
                    'sources': sources,
                    'risk_level': 'critical' if len(sources) > 5 else 'high',
                    'description': f'Multiple sources attempting to reach {target}'
                }
                convergence_points.append(convergence)
        
        return convergence_points
    
    def get_high_value_interaction_paths(self) -> List[Dict]:
        paths = []
        critical_assets = self.graph.identify_critical_assets()
        
        for asset in critical_assets[:5]:
            incoming_paths = []
            
            for edge in self.graph.edges:
                if edge['target'] == asset['node_id']:
                    incoming_paths.append({
                        'source': edge['source'],
                        'relationship': edge['relationship'],
                        'weight': edge['weight']
                    })
            
            if incoming_paths:
                path_info = {
                    'target_asset': asset['node_id'],
                    'asset_type': asset['type'],
                    'incoming_paths': incoming_paths,
                    'path_count': len(incoming_paths),
                    'risk_level': 'critical'
                }
                paths.append(path_info)
        
        return paths
