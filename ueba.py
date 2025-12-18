import hashlib
import statistics
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from collections import defaultdict

@dataclass
class UserProfile:
    user_id: str
    username: str
    department: str
    created_at: str
    baseline_established: bool
    risk_score: float = 0.0

class UserBehaviorAnalytics:
    def __init__(self):
        self.user_profiles: Dict[str, UserProfile] = {}
        self.behavior_baselines: Dict[str, Dict] = {}
        self.anomalies: List[Dict] = []
        self.insider_threats: List[Dict] = []
        self.risk_scores: Dict[str, float] = defaultdict(float)
        
    def create_user_profile(self, user_id: str, username: str, department: str = 'unknown') -> UserProfile:
        profile = UserProfile(
            user_id=user_id,
            username=username,
            department=department,
            created_at=datetime.now().isoformat(),
            baseline_established=False
        )
        self.user_profiles[user_id] = profile
        return profile
    
    def establish_baseline(self, user_id: str, activity_history: List[Dict], lookback_days: int = 30) -> Dict:
        if user_id not in self.user_profiles:
            return {'status': 'error', 'message': 'User not found'}
        
        cutoff_date = datetime.now() - timedelta(days=lookback_days)
        relevant_activities = []
        
        for activity in activity_history:
            try:
                activity_time = datetime.fromisoformat(activity.get('timestamp', datetime.now().isoformat()))
                if activity_time >= cutoff_date:
                    relevant_activities.append(activity)
            except:
                pass
        
        if len(relevant_activities) < 5:
            return {'status': 'insufficient_data', 'activities_found': len(relevant_activities)}
        
        baseline = {
            'user_id': user_id,
            'baseline_period_days': lookback_days,
            'total_activities': len(relevant_activities),
            'activity_types': defaultdict(int),
            'time_patterns': defaultdict(int),
            'accessed_resources': set(),
            'average_session_duration_minutes': 0,
            'peak_activity_hours': []
        }
        
        session_durations = []
        
        for activity in relevant_activities:
            activity_type = activity.get('activity_type', 'unknown')
            baseline['activity_types'][activity_type] += 1
            
            try:
                activity_time = datetime.fromisoformat(activity.get('timestamp'))
                hour = activity_time.hour
                baseline['time_patterns'][hour] += 1
            except:
                pass
            
            resource = activity.get('resource', 'unknown')
            baseline['accessed_resources'].add(resource)
            
            if 'duration' in activity:
                session_durations.append(activity['duration'])
        
        if session_durations:
            baseline['average_session_duration_minutes'] = statistics.mean(session_durations)
        
        baseline['peak_activity_hours'] = sorted(baseline['time_patterns'].items(), 
                                                  key=lambda x: x[1], reverse=True)[:3]
        baseline['peak_activity_hours'] = [hour for hour, _ in baseline['peak_activity_hours']]
        
        baseline['activity_types'] = dict(baseline['activity_types'])
        baseline['accessed_resources'] = list(baseline['accessed_resources'])
        
        self.behavior_baselines[user_id] = baseline
        
        if user_id in self.user_profiles:
            self.user_profiles[user_id].baseline_established = True
        
        return baseline
    
    def detect_behavioral_anomaly(self, user_id: str, activity: Dict) -> Optional[Dict]:
        if user_id not in self.behavior_baselines:
            return None
        
        baseline = self.behavior_baselines[user_id]
        anomaly_indicators = []
        anomaly_score = 0
        
        activity_type = activity.get('activity_type', 'unknown')
        if activity_type not in baseline.get('activity_types', {}):
            anomaly_indicators.append(f'Unusual activity type: {activity_type}')
            anomaly_score += 20
        
        try:
            activity_time = datetime.fromisoformat(activity.get('timestamp'))
            hour = activity_time.hour
            if hour not in baseline.get('peak_activity_hours', []):
                anomaly_indicators.append(f'Activity outside normal hours: {hour}:00')
                anomaly_score += 15
        except:
            pass
        
        duration = activity.get('duration', 0)
        avg_duration = baseline.get('average_session_duration_minutes', 0)
        if avg_duration > 0 and duration > avg_duration * 3:
            anomaly_indicators.append(f'Unusually long session: {duration} min')
            anomaly_score += 25
        
        resource = activity.get('resource', 'unknown')
        if resource not in baseline.get('accessed_resources', []):
            anomaly_indicators.append(f'Accessing unusual resource: {resource}')
            anomaly_score += 30
        
        if anomaly_score >= 50:
            anomaly = {
                'anomaly_id': hashlib.sha256(f"{user_id}{datetime.now()}".encode()).hexdigest()[:16],
                'user_id': user_id,
                'username': self.user_profiles[user_id].username,
                'activity': activity,
                'anomaly_score': anomaly_score,
                'indicators': anomaly_indicators,
                'severity': 'critical' if anomaly_score >= 80 else 'high' if anomaly_score >= 60 else 'medium',
                'timestamp': datetime.now().isoformat()
            }
            
            self.anomalies.append(anomaly)
            self.risk_scores[user_id] += anomaly_score * 0.1
            
            return anomaly
        
        return None
    
    def detect_insider_threat(self, user_id: str, activities: List[Dict]) -> Optional[Dict]:
        if len(activities) < 3:
            return None
        
        threat_indicators = []
        threat_score = 0
        
        resource_access_count = defaultdict(int)
        file_operations = defaultdict(int)
        bulk_operations = 0
        failed_auth_attempts = 0
        off_hours_activity = 0
        
        for activity in activities:
            resource = activity.get('resource', 'unknown')
            resource_access_count[resource] += 1
            
            operation = activity.get('operation', '').lower()
            if 'copy' in operation or 'export' in operation or 'download' in operation:
                file_operations['data_copy'] += 1
                threat_score += 15
            
            if 'delete' in operation:
                file_operations['delete'] += 1
                threat_score += 10
            
            if activity.get('volume_mb', 0) > 500:
                bulk_operations += 1
                threat_score += 25
            
            if activity.get('status') == 'failed' and 'auth' in operation:
                failed_auth_attempts += 1
                threat_score += 5
            
            try:
                activity_time = datetime.fromisoformat(activity.get('timestamp'))
                hour = activity_time.hour
                if hour < 6 or hour > 22:
                    off_hours_activity += 1
                    threat_score += 10
            except:
                pass
        
        unique_resources = len(set(a.get('resource') for a in activities))
        if unique_resources > 10:
            threat_indicators.append(f'Accessing {unique_resources} different resources')
            threat_score += 20
        
        if bulk_operations > 0:
            threat_indicators.append(f'{bulk_operations} large volume transfers detected')
            threat_score += 30
        
        if off_hours_activity > 0:
            threat_indicators.append(f'{off_hours_activity} off-hours activities')
            threat_score += 15
        
        if failed_auth_attempts > 5:
            threat_indicators.append('Multiple failed authentication attempts')
            threat_score += 20
        
        if threat_score >= 60:
            insider_threat = {
                'threat_id': hashlib.sha256(f"{user_id}{datetime.now()}".encode()).hexdigest()[:16],
                'user_id': user_id,
                'username': self.user_profiles[user_id].username,
                'threat_score': threat_score,
                'threat_level': 'critical' if threat_score >= 100 else 'high' if threat_score >= 80 else 'medium',
                'indicators': threat_indicators,
                'bulk_transfers': bulk_operations,
                'file_operations': dict(file_operations),
                'resources_accessed': unique_resources,
                'recommended_actions': [
                    'Immediately revoke access credentials',
                    'Forensic investigation of user activities',
                    'Preserve audit logs',
                    'Interview user manager'
                ] if threat_score >= 100 else [
                    'Monitor user activities closely',
                    'Review recent access logs',
                    'Consider access restrictions'
                ],
                'timestamp': datetime.now().isoformat()
            }
            
            self.insider_threats.append(insider_threat)
            self.risk_scores[user_id] = threat_score
            
            return insider_threat
        
        return None
    
    def calculate_user_risk_score(self, user_id: str) -> float:
        if user_id not in self.user_profiles:
            return 0.0
        
        risk_score = 0.0
        
        user_anomalies = [a for a in self.anomalies if a['user_id'] == user_id]
        risk_score += len(user_anomalies) * 5
        
        user_threats = [t for t in self.insider_threats if t['user_id'] == user_id]
        if user_threats:
            risk_score += user_threats[-1]['threat_score']
        
        risk_score += self.risk_scores[user_id]
        
        risk_score = min(100, risk_score)
        
        self.user_profiles[user_id].risk_score = risk_score
        
        return risk_score
    
    def get_risky_users(self, threshold: float = 70.0) -> List[Dict]:
        risky_users = []
        
        for user_id, profile in self.user_profiles.items():
            risk_score = self.calculate_user_risk_score(user_id)
            
            if risk_score >= threshold:
                risky_users.append({
                    'user_id': user_id,
                    'username': profile.username,
                    'department': profile.department,
                    'risk_score': risk_score,
                    'recent_anomalies': len([a for a in self.anomalies if a['user_id'] == user_id and 
                                            (datetime.now() - datetime.fromisoformat(a['timestamp'])).days < 7]),
                    'threat_count': len([t for t in self.insider_threats if t['user_id'] == user_id])
                })
        
        return sorted(risky_users, key=lambda x: x['risk_score'], reverse=True)
    
    def get_user_activity_timeline(self, user_id: str, days: int = 7) -> List[Dict]:
        if user_id not in self.user_profiles:
            return []
        
        cutoff_date = datetime.now() - timedelta(days=days)
        user_anomalies = [a for a in self.anomalies if a['user_id'] == user_id]
        
        timeline = []
        
        for anomaly in user_anomalies:
            try:
                anomaly_time = datetime.fromisoformat(anomaly.get('timestamp'))
                if anomaly_time >= cutoff_date:
                    timeline.append({
                        'type': 'anomaly',
                        'timestamp': anomaly['timestamp'],
                        'severity': anomaly.get('severity'),
                        'details': anomaly.get('indicators', [])
                    })
            except:
                pass
        
        for threat in self.insider_threats:
            if threat['user_id'] == user_id:
                try:
                    threat_time = datetime.fromisoformat(threat.get('timestamp'))
                    if threat_time >= cutoff_date:
                        timeline.append({
                            'type': 'threat',
                            'timestamp': threat['timestamp'],
                            'severity': threat.get('threat_level'),
                            'details': threat.get('indicators', [])
                        })
                except:
                    pass
        
        return sorted(timeline, key=lambda x: x['timestamp'])
    
    def generate_user_behavior_report(self, user_id: str) -> Dict:
        if user_id not in self.user_profiles:
            return {'status': 'error', 'message': 'User not found'}
        
        profile = self.user_profiles[user_id]
        baseline = self.behavior_baselines.get(user_id, {})
        risk_score = self.calculate_user_risk_score(user_id)
        
        report = {
            'user_id': user_id,
            'username': profile.username,
            'department': profile.department,
            'baseline_established': profile.baseline_established,
            'risk_score': risk_score,
            'risk_level': 'critical' if risk_score >= 80 else 'high' if risk_score >= 60 else 'medium' if risk_score >= 40 else 'low',
            'baseline': baseline,
            'recent_anomalies': len([a for a in self.anomalies if a['user_id'] == user_id]),
            'threat_detections': len([t for t in self.insider_threats if t['user_id'] == user_id]),
            'generated_at': datetime.now().isoformat()
        }
        
        return report
