import hashlib
import json
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from enum import Enum
from collections import defaultdict

class CaseStatus(Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    CLOSED = "closed"

class CasePriority(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class CaseType(Enum):
    MALWARE = "malware"
    INTRUSION = "intrusion"
    DATA_BREACH = "data_breach"
    POLICY_VIOLATION = "policy_violation"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    INSIDER_THREAT = "insider_threat"

class Case:
    def __init__(self, case_id: str, title: str, case_type: CaseType, severity: str, 
                 description: str = '', assigned_to: str = None):
        self.case_id = case_id
        self.title = title
        self.case_type = case_type
        self.severity = severity
        self.description = description
        self.assigned_to = assigned_to
        self.status = CaseStatus.OPEN
        self.priority = CasePriority.MEDIUM
        self.created_at = datetime.now()
        self.updated_at = datetime.now()
        self.closed_at = None
        self.evidence_items: List[Dict] = []
        self.investigation_notes: List[Dict] = []
        self.activities_log: List[Dict] = []
        self.related_alerts: List[str] = []
        self.indicators: List[Dict] = []
        
    def add_evidence(self, evidence_type: str, description: str, data: Any) -> Dict:
        evidence = {
            'evidence_id': hashlib.sha256(f"{self.case_id}{datetime.now()}".encode()).hexdigest()[:16],
            'type': evidence_type,
            'description': description,
            'data': data,
            'collected_at': datetime.now().isoformat(),
            'chain_of_custody': []
        }
        self.evidence_items.append(evidence)
        self._log_activity('evidence_added', f'Added {evidence_type} evidence')
        return evidence
    
    def add_investigation_note(self, note_text: str, author: str = 'system') -> Dict:
        note = {
            'note_id': hashlib.sha256(f"{self.case_id}{datetime.now()}".encode()).hexdigest()[:16],
            'text': note_text,
            'author': author,
            'timestamp': datetime.now().isoformat()
        }
        self.investigation_notes.append(note)
        self._log_activity('note_added', f'Note added by {author}')
        return note
    
    def add_related_alert(self, alert_id: str):
        if alert_id not in self.related_alerts:
            self.related_alerts.append(alert_id)
            self._log_activity('alert_linked', f'Alert {alert_id} linked')
    
    def add_indicator(self, indicator_type: str, indicator_value: str, source: str = '') -> Dict:
        indicator = {
            'indicator_id': hashlib.sha256(f"{indicator_value}{datetime.now()}".encode()).hexdigest()[:16],
            'type': indicator_type,
            'value': indicator_value,
            'source': source,
            'added_at': datetime.now().isoformat()
        }
        self.indicators.append(indicator)
        self._log_activity('indicator_added', f'Indicator {indicator_type}:{indicator_value}')
        return indicator
    
    def _log_activity(self, activity_type: str, description: str):
        activity = {
            'activity_id': hashlib.sha256(f"{self.case_id}{datetime.now()}".encode()).hexdigest()[:16],
            'type': activity_type,
            'description': description,
            'timestamp': datetime.now().isoformat()
        }
        self.activities_log.append(activity)
        self.updated_at = datetime.now()
    
    def change_status(self, new_status: CaseStatus, reason: str = ''):
        self.status = new_status
        self._log_activity('status_changed', f'Status changed to {new_status.value}: {reason}')
        
        if new_status == CaseStatus.CLOSED:
            self.closed_at = datetime.now()
    
    def change_priority(self, new_priority: CasePriority, reason: str = ''):
        self.priority = new_priority
        self._log_activity('priority_changed', f'Priority changed to {new_priority.value}')
    
    def assign_to(self, analyst: str):
        self.assigned_to = analyst
        self._log_activity('assigned', f'Case assigned to {analyst}')
    
    def get_case_timeline(self) -> List[Dict]:
        timeline = []
        
        timeline.append({
            'timestamp': self.created_at.isoformat(),
            'event': 'Case created',
            'type': 'case_creation'
        })
        
        for activity in sorted(self.activities_log, key=lambda x: x['timestamp']):
            timeline.append({
                'timestamp': activity['timestamp'],
                'event': activity['description'],
                'type': activity['type']
            })
        
        if self.closed_at:
            timeline.append({
                'timestamp': self.closed_at.isoformat(),
                'event': 'Case closed',
                'type': 'case_closure'
            })
        
        return timeline
    
    def get_case_summary(self) -> Dict:
        return {
            'case_id': self.case_id,
            'title': self.title,
            'type': self.case_type.value,
            'severity': self.severity,
            'status': self.status.value,
            'priority': self.priority.value,
            'assigned_to': self.assigned_to,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat(),
            'closed_at': self.closed_at.isoformat() if self.closed_at else None,
            'evidence_count': len(self.evidence_items),
            'notes_count': len(self.investigation_notes),
            'related_alerts': len(self.related_alerts),
            'indicators': len(self.indicators),
            'days_open': (datetime.now() - self.created_at).days if self.status != CaseStatus.CLOSED else (self.closed_at - self.created_at).days
        }

class CaseManagementSystem:
    def __init__(self):
        self.cases: Dict[str, Case] = {}
        self.case_templates: Dict[str, Dict] = {}
        self.runbooks: Dict[str, Dict] = {}
        self.playbook_executions: List[Dict] = []
        
    def create_case(self, title: str, case_type: CaseType, severity: str, 
                    description: str = '', assigned_to: str = None) -> Case:
        case_id = hashlib.sha256(f"{title}{datetime.now()}".encode()).hexdigest()[:16]
        case = Case(case_id, title, case_type, severity, description, assigned_to)
        self.cases[case_id] = case
        return case
    
    def create_case_from_alert(self, alert: Dict) -> Case:
        case_type = self._map_alert_to_case_type(alert)
        severity = alert.get('severity', 'medium')
        title = f"Incident: {alert.get('title', 'Unknown')}"
        
        case = self.create_case(title, case_type, severity, alert.get('description', ''))
        case.add_related_alert(alert.get('alert_id', ''))
        case.add_evidence('alert', 'Original alert', alert)
        
        return case
    
    def _map_alert_to_case_type(self, alert: Dict) -> CaseType:
        alert_type = alert.get('event_type', '').lower()
        
        if 'malware' in alert_type:
            return CaseType.MALWARE
        elif 'intrusion' in alert_type or 'lateral' in alert_type:
            return CaseType.INTRUSION
        elif 'exfil' in alert_type or 'data' in alert_type:
            return CaseType.DATA_BREACH
        elif 'insider' in alert_type:
            return CaseType.INSIDER_THREAT
        else:
            return CaseType.SUSPICIOUS_ACTIVITY
    
    def get_case(self, case_id: str) -> Optional[Case]:
        return self.cases.get(case_id)
    
    def get_active_cases(self) -> List[Case]:
        return [c for c in self.cases.values() if c.status in [CaseStatus.OPEN, CaseStatus.IN_PROGRESS]]
    
    def get_cases_by_analyst(self, analyst: str) -> List[Case]:
        return [c for c in self.cases.values() if c.assigned_to == analyst and c.status != CaseStatus.CLOSED]
    
    def create_case_template(self, template_name: str, case_type: CaseType, 
                            steps: List[Dict], evidence_checklist: List[str]) -> Dict:
        template = {
            'template_id': hashlib.sha256(f"{template_name}{datetime.now()}".encode()).hexdigest()[:16],
            'name': template_name,
            'case_type': case_type.value,
            'steps': steps,
            'evidence_checklist': evidence_checklist,
            'created_at': datetime.now().isoformat()
        }
        self.case_templates[template['template_id']] = template
        return template
    
    def create_runbook(self, runbook_name: str, threat_type: str, actions: List[Dict]) -> Dict:
        runbook = {
            'runbook_id': hashlib.sha256(f"{runbook_name}{datetime.now()}".encode()).hexdigest()[:16],
            'name': runbook_name,
            'threat_type': threat_type,
            'actions': actions,
            'created_at': datetime.now().isoformat(),
            'execution_count': 0
        }
        self.runbooks[runbook['runbook_id']] = runbook
        return runbook
    
    def execute_playbook(self, case_id: str, runbook_id: str) -> Dict:
        case = self.get_case(case_id)
        runbook = self.runbooks.get(runbook_id)
        
        if not case or not runbook:
            return {'status': 'error', 'message': 'Case or runbook not found'}
        
        execution = {
            'execution_id': hashlib.sha256(f"{case_id}{runbook_id}{datetime.now()}".encode()).hexdigest()[:16],
            'case_id': case_id,
            'runbook_id': runbook_id,
            'started_at': datetime.now().isoformat(),
            'completed_at': None,
            'status': 'in_progress',
            'actions_executed': [],
            'action_results': []
        }
        
        for idx, action in enumerate(runbook['actions']):
            action_result = {
                'action_id': action.get('id', f'action_{idx}'),
                'action_name': action.get('name'),
                'status': 'completed',
                'result': 'success',
                'executed_at': datetime.now().isoformat(),
                'output': action.get('expected_output', 'Action executed')
            }
            execution['actions_executed'].append(action['id'])
            execution['action_results'].append(action_result)
            case._log_activity('playbook_action', f'Playbook action executed: {action.get("name")}')
        
        execution['completed_at'] = datetime.now().isoformat()
        execution['status'] = 'completed'
        
        self.playbook_executions.append(execution)
        self.runbooks[runbook_id]['execution_count'] += 1
        
        return execution
    
    def generate_case_report(self, case_id: str, report_type: str = 'full') -> Optional[Dict]:
        case = self.get_case(case_id)
        if not case:
            return None
        
        report = {
            'report_id': hashlib.sha256(f"{case_id}{datetime.now()}".encode()).hexdigest()[:16],
            'case_id': case_id,
            'case_summary': case.get_case_summary(),
            'generated_at': datetime.now().isoformat()
        }
        
        if report_type in ['full', 'evidence']:
            report['evidence_summary'] = {
                'total_items': len(case.evidence_items),
                'items': [
                    {
                        'evidence_id': e['evidence_id'],
                        'type': e['type'],
                        'description': e['description'],
                        'collected_at': e['collected_at']
                    } for e in case.evidence_items
                ]
            }
        
        if report_type in ['full', 'investigation']:
            report['investigation_summary'] = {
                'total_notes': len(case.investigation_notes),
                'notes': [
                    {
                        'text': n['text'][:200],
                        'author': n['author'],
                        'timestamp': n['timestamp']
                    } for n in case.investigation_notes[-10:]
                ]
            }
        
        if report_type in ['full', 'indicators']:
            report['indicators_summary'] = {
                'total_indicators': len(case.indicators),
                'by_type': defaultdict(int)
            }
            for indicator in case.indicators:
                report['indicators_summary']['by_type'][indicator['type']] += 1
            report['indicators_summary']['by_type'] = dict(report['indicators_summary']['by_type'])
        
        if report_type in ['full', 'timeline']:
            report['timeline'] = case.get_case_timeline()
        
        return report
    
    def export_case(self, case_id: str, format_type: str = 'json') -> Optional[str]:
        case = self.get_case(case_id)
        if not case:
            return None
        
        case_data = {
            'case': case.get_case_summary(),
            'evidence': case.evidence_items,
            'notes': case.investigation_notes,
            'indicators': case.indicators,
            'activities': case.activities_log,
            'related_alerts': case.related_alerts
        }
        
        if format_type == 'json':
            return json.dumps(case_data, indent=2, default=str)
        
        return None
    
    def get_case_statistics(self) -> Dict:
        stats = {
            'total_cases': len(self.cases),
            'open_cases': len(self.get_active_cases()),
            'closed_cases': sum(1 for c in self.cases.values() if c.status == CaseStatus.CLOSED),
            'by_type': defaultdict(int),
            'by_severity': defaultdict(int),
            'by_status': defaultdict(int),
            'average_resolution_time_days': 0
        }
        
        resolution_times = []
        
        for case in self.cases.values():
            stats['by_type'][case.case_type.value] += 1
            stats['by_severity'][case.severity] += 1
            stats['by_status'][case.status.value] += 1
            
            if case.status == CaseStatus.CLOSED and case.closed_at:
                resolution_days = (case.closed_at - case.created_at).days
                resolution_times.append(resolution_days)
        
        if resolution_times:
            stats['average_resolution_time_days'] = sum(resolution_times) / len(resolution_times)
        
        stats['by_type'] = dict(stats['by_type'])
        stats['by_severity'] = dict(stats['by_severity'])
        stats['by_status'] = dict(stats['by_status'])
        
        return stats
    
    def get_recommended_playbooks(self, case: Case) -> List[Dict]:
        recommendations = []
        
        case_type_to_threats = {
            CaseType.MALWARE.value: ['malware_detection', 'malware_removal'],
            CaseType.INTRUSION.value: ['intrusion_response', 'lateral_movement_containment'],
            CaseType.DATA_BREACH.value: ['data_breach_response', 'forensics'],
            CaseType.INSIDER_THREAT.value: ['insider_threat_investigation', 'access_revocation'],
            CaseType.POLICY_VIOLATION.value: ['policy_violation_response']
        }
        
        threat_types = case_type_to_threats.get(case.case_type.value, [])
        
        for runbook in self.runbooks.values():
            if runbook['threat_type'] in threat_types:
                recommendations.append({
                    'runbook_id': runbook['runbook_id'],
                    'name': runbook['name'],
                    'threat_type': runbook['threat_type']
                })
        
        return recommendations
