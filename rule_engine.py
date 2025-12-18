import hashlib
import re
import json
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Callable
from dataclasses import dataclass
from enum import Enum
from collections import defaultdict

class RuleType(Enum):
    SIGMA = "sigma"
    YARA = "yara"
    CUSTOM = "custom"
    CORRELATION = "correlation"

class RuleStatus(Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    TESTING = "testing"
    DEPRECATED = "deprecated"

@dataclass
class RuleMatch:
    rule_id: str
    rule_name: str
    event: Dict[str, Any]
    match_details: Dict[str, Any]
    confidence: float
    timestamp: str

class Rule:
    def __init__(self, rule_id: str, name: str, description: str, rule_type: RuleType, 
                 conditions: Dict, severity: str, mitre_tactics: List[str] = None):
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.rule_type = rule_type
        self.conditions = conditions
        self.severity = severity
        self.mitre_tactics = mitre_tactics or []
        self.status = RuleStatus.ACTIVE
        self.created_at = datetime.now()
        self.updated_at = datetime.now()
        self.match_count = 0
        self.false_positive_count = 0
        self.test_results = []
        
    def to_dict(self) -> Dict:
        return {
            'rule_id': self.rule_id,
            'name': self.name,
            'description': self.description,
            'rule_type': self.rule_type.value,
            'conditions': self.conditions,
            'severity': self.severity,
            'mitre_tactics': self.mitre_tactics,
            'status': self.status.value,
            'created_at': self.created_at.isoformat(),
            'match_count': self.match_count,
            'false_positives': self.false_positive_count
        }

class RuleEngine:
    def __init__(self):
        self.rules: Dict[str, Rule] = {}
        self.matches: List[RuleMatch] = []
        self.rule_performance: Dict[str, Dict] = {}
        self.sandboxed_tests: List[Dict] = []
        self.feedback_history: List[Dict] = []
        
    def create_sigma_rule(self, name: str, description: str, conditions: Dict, 
                         severity: str, mitre_tactics: List[str] = None) -> Rule:
        rule_id = hashlib.sha256(f"{name}{datetime.now()}".encode()).hexdigest()[:16]
        rule = Rule(rule_id, name, description, RuleType.SIGMA, conditions, severity, mitre_tactics)
        self.rules[rule_id] = rule
        self._initialize_rule_performance(rule_id)
        return rule
    
    def create_yara_rule(self, name: str, description: str, patterns: Dict, 
                        severity: str, mitre_tactics: List[str] = None) -> Rule:
        rule_id = hashlib.sha256(f"{name}{datetime.now()}".encode()).hexdigest()[:16]
        rule = Rule(rule_id, name, description, RuleType.YARA, patterns, severity, mitre_tactics)
        self.rules[rule_id] = rule
        self._initialize_rule_performance(rule_id)
        return rule
    
    def create_correlation_rule(self, name: str, description: str, event_types: List[str],
                               time_window_seconds: int, severity: str) -> Rule:
        rule_id = hashlib.sha256(f"{name}{datetime.now()}".encode()).hexdigest()[:16]
        conditions = {
            'event_types': event_types,
            'time_window': time_window_seconds,
            'correlation_method': 'temporal'
        }
        rule = Rule(rule_id, name, description, RuleType.CORRELATION, conditions, severity)
        self.rules[rule_id] = rule
        self._initialize_rule_performance(rule_id)
        return rule
    
    def _initialize_rule_performance(self, rule_id: str):
        self.rule_performance[rule_id] = {
            'total_matches': 0,
            'true_positives': 0,
            'false_positives': 0,
            'precision': 0.0,
            'detection_latency_ms': [],
            'last_match_time': None
        }
    
    def evaluate_sigma_rule(self, rule: Rule, event: Dict) -> Optional[RuleMatch]:
        conditions = rule.conditions
        match_details = {}
        all_matched = True
        
        for condition_key, condition_value in conditions.items():
            if condition_key in event:
                event_value = event[condition_key]
                
                if isinstance(condition_value, dict):
                    if 'equals' in condition_value:
                        if event_value != condition_value['equals']:
                            all_matched = False
                    elif 'contains' in condition_value:
                        if condition_value['contains'] not in str(event_value):
                            all_matched = False
                    elif 'regex' in condition_value:
                        if not re.search(condition_value['regex'], str(event_value)):
                            all_matched = False
                    
                    if all_matched:
                        match_details[condition_key] = event_value
                elif condition_value == event_value:
                    match_details[condition_key] = event_value
                else:
                    all_matched = False
            else:
                all_matched = False
        
        if all_matched:
            confidence = self._calculate_confidence(rule, match_details)
            match = RuleMatch(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                event=event,
                match_details=match_details,
                confidence=confidence,
                timestamp=datetime.now().isoformat()
            )
            return match
        
        return None
    
    def evaluate_yara_rule(self, rule: Rule, event: Dict) -> Optional[RuleMatch]:
        patterns = rule.conditions
        match_details = {}
        matched_patterns = []
        
        for pattern_name, pattern in patterns.items():
            event_str = json.dumps(event)
            
            if isinstance(pattern, str) and re.search(pattern, event_str):
                matched_patterns.append(pattern_name)
                match_details[pattern_name] = 'matched'
        
        if len(matched_patterns) >= len(patterns) * 0.7:
            confidence = (len(matched_patterns) / len(patterns)) * 100
            match = RuleMatch(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                event=event,
                match_details=match_details,
                confidence=confidence,
                timestamp=datetime.now().isoformat()
            )
            return match
        
        return None
    
    def evaluate_correlation_rule(self, rule: Rule, events: List[Dict]) -> Optional[RuleMatch]:
        event_types = rule.conditions.get('event_types', [])
        time_window = rule.conditions.get('time_window', 3600)
        
        now = datetime.now()
        cutoff_time = now - timedelta(seconds=time_window)
        
        recent_events = defaultdict(list)
        
        for event in events:
            try:
                event_time = datetime.fromisoformat(event.get('timestamp', datetime.now().isoformat()))
                if event_time >= cutoff_time:
                    event_type = event.get('event_type', 'unknown')
                    recent_events[event_type].append(event)
            except:
                pass
        
        correlation_count = sum(1 for et in event_types if et in recent_events and len(recent_events[et]) > 0)
        
        if correlation_count >= len(event_types) * 0.7:
            match_details = {et: len(recent_events.get(et, [])) for et in event_types}
            confidence = (correlation_count / len(event_types)) * 100
            
            match = RuleMatch(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                event={'correlated_events': len(events)},
                match_details=match_details,
                confidence=confidence,
                timestamp=datetime.now().isoformat()
            )
            return match
        
        return None
    
    def _calculate_confidence(self, rule: Rule, match_details: Dict) -> float:
        base_confidence = {
            'critical': 95,
            'high': 85,
            'medium': 70,
            'low': 50
        }
        
        base = base_confidence.get(rule.severity, 70)
        
        detail_bonus = min(20, len(match_details) * 5)
        performance_factor = 1.0
        
        if rule.rule_id in self.rule_performance:
            perf = self.rule_performance[rule.rule_id]
            if perf['total_matches'] > 0:
                precision = perf['true_positives'] / max(1, perf['total_matches'])
                performance_factor = 0.5 + (precision * 0.5)
        
        final_confidence = min(100, (base + detail_bonus) * performance_factor)
        return final_confidence
    
    def test_rule(self, rule_id: str, test_events: List[Dict]) -> Dict:
        rule = self.rules.get(rule_id)
        if not rule:
            return {'status': 'error', 'message': 'Rule not found'}
        
        rule.status = RuleStatus.TESTING
        
        test_result = {
            'rule_id': rule_id,
            'test_timestamp': datetime.now().isoformat(),
            'total_events_tested': len(test_events),
            'matches': [],
            'false_positive_rate': 0.0,
            'detection_rate': 0.0,
            'performance': {}
        }
        
        for event in test_events:
            match = None
            if rule.rule_type == RuleType.SIGMA:
                match = self.evaluate_sigma_rule(rule, event)
            elif rule.rule_type == RuleType.YARA:
                match = self.evaluate_yara_rule(rule, event)
            elif rule.rule_type == RuleType.CORRELATION:
                match = self.evaluate_correlation_rule(rule, [event])
            
            if match:
                test_result['matches'].append({
                    'event_id': event.get('event_id'),
                    'confidence': match.confidence,
                    'match_details': match.match_details
                })
        
        detection_rate = len(test_result['matches']) / len(test_events) if test_events else 0
        test_result['detection_rate'] = detection_rate
        
        rule.test_results.append(test_result)
        
        if detection_rate > 0.7:
            rule.status = RuleStatus.ACTIVE
        
        return test_result
    
    def evaluate_rules(self, event: Dict) -> List[RuleMatch]:
        matches = []
        
        for rule in self.rules.values():
            if rule.status != RuleStatus.ACTIVE:
                continue
            
            match = None
            if rule.rule_type == RuleType.SIGMA:
                match = self.evaluate_sigma_rule(rule, event)
            elif rule.rule_type == RuleType.YARA:
                match = self.evaluate_yara_rule(rule, event)
            
            if match:
                matches.append(match)
                rule.match_count += 1
                self.rule_performance[rule.rule_id]['total_matches'] += 1
                self.rule_performance[rule.rule_id]['last_match_time'] = datetime.now()
        
        self.matches.extend(matches)
        return matches
    
    def report_feedback(self, rule_id: str, match_id: str, feedback: str):
        feedback_entry = {
            'rule_id': rule_id,
            'match_id': match_id,
            'feedback': feedback,
            'timestamp': datetime.now().isoformat()
        }
        
        self.feedback_history.append(feedback_entry)
        
        rule = self.rules.get(rule_id)
        if rule and feedback == 'false_positive':
            rule.false_positive_count += 1
            self.rule_performance[rule_id]['false_positives'] += 1
        elif rule and feedback == 'true_positive':
            self.rule_performance[rule_id]['true_positives'] += 1
    
    def optimize_rule(self, rule_id: str) -> Dict:
        rule = self.rules.get(rule_id)
        if not rule:
            return {'status': 'error'}
        
        perf = self.rule_performance[rule_id]
        
        if perf['total_matches'] == 0:
            return {'optimization': 'rule_has_no_matches', 'suggestion': 'Review rule conditions'}
        
        precision = perf['true_positives'] / max(1, perf['total_matches'])
        
        optimization = {
            'rule_id': rule_id,
            'current_precision': precision,
            'suggestions': []
        }
        
        if perf['false_positives'] > perf['true_positives']:
            optimization['suggestions'].append('Add more specific conditions to reduce false positives')
        
        if precision < 0.7:
            optimization['suggestions'].append('Review and refine rule logic')
        
        avg_latency = sum(perf['detection_latency_ms']) / len(perf['detection_latency_ms']) if perf['detection_latency_ms'] else 0
        if avg_latency > 1000:
            optimization['suggestions'].append('Optimize rule for better performance')
        
        return optimization
    
    def sandbox_test_rule(self, rule_config: Dict, test_data: List[Dict]) -> Dict:
        temp_rule = Rule(
            rule_id='sandbox_' + hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:16],
            name=rule_config.get('name', 'sandbox_rule'),
            description=rule_config.get('description', ''),
            rule_type=RuleType[rule_config.get('type', 'SIGMA')],
            conditions=rule_config.get('conditions', {}),
            severity=rule_config.get('severity', 'medium')
        )
        
        test_result = self.test_rule(temp_rule.rule_id, test_data)
        self.sandboxed_tests.append(test_result)
        
        return {
            'sandbox_test_id': test_result['rule_id'],
            'results': test_result,
            'recommendation': 'Deploy' if test_result['detection_rate'] > 0.7 else 'Refine and retry'
        }
    
    def get_rule_metrics(self, rule_id: str) -> Dict:
        rule = self.rules.get(rule_id)
        if not rule:
            return {}
        
        perf = self.rule_performance[rule_id]
        
        return {
            'rule_name': rule.name,
            'total_matches': perf['total_matches'],
            'true_positives': perf['true_positives'],
            'false_positives': perf['false_positives'],
            'precision': perf['true_positives'] / max(1, perf['total_matches']),
            'match_count': rule.match_count,
            'false_positive_rate': rule.false_positive_count / max(1, rule.match_count),
            'last_match': perf['last_match_time']
        }
    
    def export_rules(self, format_type: str = 'json') -> str:
        rules_data = [rule.to_dict() for rule in self.rules.values()]
        
        if format_type == 'json':
            return json.dumps(rules_data, indent=2, default=str)
        
        return ''
    
    def import_rules(self, rules_data: List[Dict]) -> int:
        imported_count = 0
        
        for rule_data in rules_data:
            try:
                rule = Rule(
                    rule_id=rule_data.get('rule_id') or hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:16],
                    name=rule_data.get('name'),
                    description=rule_data.get('description'),
                    rule_type=RuleType[rule_data.get('rule_type', 'CUSTOM')],
                    conditions=rule_data.get('conditions', {}),
                    severity=rule_data.get('severity', 'medium'),
                    mitre_tactics=rule_data.get('mitre_tactics', [])
                )
                self.rules[rule.rule_id] = rule
                self._initialize_rule_performance(rule.rule_id)
                imported_count += 1
            except:
                pass
        
        return imported_count
