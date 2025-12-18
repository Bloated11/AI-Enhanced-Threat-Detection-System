import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass
from collections import defaultdict
import statistics

@dataclass
class RiskForecast:
    forecast_id: str
    metric: str
    current_value: float
    predicted_value: float
    confidence: float
    trend: str
    days_ahead: int
    timestamp: str

class PredictiveAnalyticsEngine:
    def __init__(self):
        self.historical_metrics: Dict[str, List[Tuple[datetime, float]]] = defaultdict(list)
        self.anomaly_trends: List[Dict] = []
        self.attack_predictions: List[Dict] = []
        self.forecasts: List[RiskForecast] = []
        self.baseline_stats: Dict[str, Dict] = {}
        
    def add_metric_datapoint(self, metric_name: str, value: float, timestamp: datetime = None):
        if timestamp is None:
            timestamp = datetime.now()
        self.historical_metrics[metric_name].append((timestamp, value))
    
    def calculate_metric_statistics(self, metric_name: str, lookback_days: int = 30) -> Dict:
        cutoff_date = datetime.now() - timedelta(days=lookback_days)
        values = [v for t, v in self.historical_metrics[metric_name] if t >= cutoff_date]
        
        if not values:
            return {}
        
        stats = {
            'metric': metric_name,
            'count': len(values),
            'mean': statistics.mean(values),
            'median': statistics.median(values),
            'stdev': statistics.stdev(values) if len(values) > 1 else 0,
            'min': min(values),
            'max': max(values),
            'range': max(values) - min(values)
        }
        
        self.baseline_stats[metric_name] = stats
        return stats
    
    def forecast_alert_volume(self, alert_history: List[Dict], days_ahead: int = 7) -> Dict:
        hourly_counts = defaultdict(int)
        
        for alert in alert_history:
            try:
                alert_time = datetime.fromisoformat(alert.get('timestamp', datetime.now().isoformat()))
                hour_key = alert_time.strftime('%Y-%m-%d %H:00')
                hourly_counts[hour_key] += 1
            except:
                pass
        
        if len(hourly_counts) < 3:
            return {'forecast': 'insufficient_data'}
        
        sorted_hours = sorted(hourly_counts.items())
        values = [count for _, count in sorted_hours[-48:]]
        
        trend = 'increasing' if values[-1] > values[0] else 'decreasing' if values[-1] < values[0] else 'stable'
        
        mean_value = statistics.mean(values)
        stdev = statistics.stdev(values) if len(values) > 1 else 0
        
        forecast = {
            'forecast_id': hashlib.sha256(f"alert_volume_{datetime.now()}".encode()).hexdigest()[:16],
            'metric': 'alert_volume',
            'current_value': values[-1],
            'predicted_value': mean_value + (stdev * 0.5 if trend == 'increasing' else -stdev * 0.5),
            'confidence': min(95, 60 + len(values) / 48 * 20),
            'trend': trend,
            'days_ahead': days_ahead,
            'baseline': mean_value,
            'stdev': stdev,
            'timestamp': datetime.now().isoformat()
        }
        
        risk_forecast = RiskForecast(
            forecast_id=forecast['forecast_id'],
            metric=forecast['metric'],
            current_value=forecast['current_value'],
            predicted_value=forecast['predicted_value'],
            confidence=forecast['confidence'],
            trend=forecast['trend'],
            days_ahead=forecast['days_ahead'],
            timestamp=forecast['timestamp']
        )
        self.forecasts.append(risk_forecast)
        return forecast
    
    def forecast_attack_likelihood(self, events: List[Dict], severity_weight: float = 0.4) -> Dict:
        time_window = datetime.now() - timedelta(hours=24)
        recent_events = [e for e in events if datetime.fromisoformat(e.get('timestamp', datetime.now().isoformat())) >= time_window]
        
        if not recent_events:
            return {'likelihood': 'low', 'score': 10}
        
        severity_scores = {'critical': 100, 'high': 75, 'medium': 50, 'low': 25}
        
        weighted_severity = 0
        event_count = len(recent_events)
        
        for event in recent_events:
            severity = event.get('severity', 'medium')
            weighted_severity += severity_scores.get(severity, 50)
        
        avg_severity = weighted_severity / event_count if event_count > 0 else 0
        
        attack_indicators = {
            'reconnaissance': sum(1 for e in recent_events if 'scan' in e.get('event_type', '').lower()),
            'exploitation_attempts': sum(1 for e in recent_events if 'attempted' in str(e).lower()),
            'lateral_movement': sum(1 for e in recent_events if 'lateral' in str(e).lower()),
            'persistence_attempts': sum(1 for e in recent_events if 'persistence' in str(e).lower())
        }
        
        indicator_count = sum(1 for count in attack_indicators.values() if count > 0)
        indicator_score = indicator_count * 20
        
        final_score = int((avg_severity * severity_weight + indicator_score * (1 - severity_weight)))
        
        likelihood = 'critical' if final_score >= 80 else 'high' if final_score >= 60 else 'medium' if final_score >= 40 else 'low'
        
        prediction = {
            'forecast_id': hashlib.sha256(f"attack_likelihood_{datetime.now()}".encode()).hexdigest()[:16],
            'metric': 'attack_likelihood',
            'likelihood': likelihood,
            'score': final_score,
            'confidence': min(98, 50 + event_count * 2),
            'recent_event_count': event_count,
            'avg_severity': round(avg_severity, 2),
            'indicators': attack_indicators,
            'recommended_actions': self._get_recommendations(likelihood),
            'timestamp': datetime.now().isoformat()
        }
        
        self.attack_predictions.append(prediction)
        return prediction
    
    def forecast_anomaly_evolution(self, anomaly_history: List[Dict], days_ahead: int = 7) -> Dict:
        if len(anomaly_history) < 3:
            return {'status': 'insufficient_data'}
        
        sorted_anomalies = sorted(anomaly_history, key=lambda x: x.get('timestamp', ''))
        
        anomaly_types = defaultdict(int)
        severity_progression = []
        frequency_trend = []
        
        lookback_days = 30
        cutoff_date = datetime.now() - timedelta(days=lookback_days)
        
        daily_counts = defaultdict(int)
        for anomaly in sorted_anomalies:
            try:
                anomaly_time = datetime.fromisoformat(anomaly.get('timestamp', datetime.now().isoformat()))
                if anomaly_time >= cutoff_date:
                    day_key = anomaly_time.strftime('%Y-%m-%d')
                    daily_counts[day_key] += 1
                    anomaly_types[anomaly.get('type', 'unknown')] += 1
                    severity_progression.append(anomaly.get('severity_score', 50))
            except:
                pass
        
        if daily_counts:
            frequency_trend = [count for _, count in sorted(daily_counts.items())]
        
        trend = 'worsening' if (frequency_trend and frequency_trend[-1] > frequency_trend[0]) else 'improving' if frequency_trend else 'stable'
        
        evolution = {
            'forecast_id': hashlib.sha256(f"anomaly_evolution_{datetime.now()}".encode()).hexdigest()[:16],
            'metric': 'anomaly_evolution',
            'current_trend': trend,
            'days_ahead': days_ahead,
            'anomaly_types_detected': dict(anomaly_types),
            'frequency_progression': frequency_trend,
            'severity_trend': 'escalating' if severity_progression and severity_progression[-1] > severity_progression[0] else 'de-escalating',
            'predicted_evolution': self._predict_evolution_pattern(frequency_trend),
            'confidence': min(92, 40 + len(anomaly_history) * 2),
            'timestamp': datetime.now().isoformat()
        }
        
        self.anomaly_trends.append(evolution)
        return evolution
    
    def _predict_evolution_pattern(self, trend_data: List[int]) -> str:
        if len(trend_data) < 2:
            return 'stable'
        
        recent = trend_data[-5:] if len(trend_data) >= 5 else trend_data
        
        if all(x >= y for x, y in zip(recent[1:], recent[:-1])):
            return 'exponential_growth'
        elif all(x <= y for x, y in zip(recent[1:], recent[:-1])):
            return 'decline'
        else:
            return 'fluctuating'
    
    def forecast_resource_impact(self, alerts: List[Dict], lookback_days: int = 7) -> Dict:
        cutoff_date = datetime.now() - timedelta(days=lookback_days)
        relevant_alerts = [a for a in alerts if datetime.fromisoformat(a.get('timestamp', datetime.now().isoformat())) >= cutoff_date]
        
        if not relevant_alerts:
            return {'impact': 'minimal'}
        
        affected_hosts = set(a.get('affected_host', 'unknown') for a in relevant_alerts)
        affected_users = set(a.get('user', 'unknown') for a in relevant_alerts)
        affected_systems = set(a.get('system', 'unknown') for a in relevant_alerts)
        
        impact_score = (len(affected_hosts) * 20 + len(affected_users) * 15 + len(affected_systems) * 10)
        
        business_impact = {
            'forecast_id': hashlib.sha256(f"resource_impact_{datetime.now()}".encode()).hexdigest()[:16],
            'metric': 'resource_impact',
            'impact_level': 'critical' if impact_score > 150 else 'high' if impact_score > 100 else 'medium' if impact_score > 50 else 'low',
            'impact_score': impact_score,
            'affected_hosts_count': len(affected_hosts),
            'affected_users_count': len(affected_users),
            'affected_systems_count': len(affected_systems),
            'estimated_remediation_hours': min(48, max(1, impact_score / 25)),
            'confidence': min(90, 50 + len(relevant_alerts) / 100 * 30),
            'timestamp': datetime.now().isoformat()
        }
        
        return business_impact
    
    def detect_seasonal_patterns(self, historical_data: Dict[str, List[Tuple[datetime, float]]]) -> Dict:
        patterns = {}
        
        for metric_name, datapoints in historical_data.items():
            if len(datapoints) < 14:
                continue
            
            hourly_stats = defaultdict(list)
            for timestamp, value in datapoints:
                hour = timestamp.hour
                hourly_stats[hour].append(value)
            
            seasonal = {}
            for hour, values in hourly_stats.items():
                seasonal[hour] = {
                    'avg': statistics.mean(values),
                    'stdev': statistics.stdev(values) if len(values) > 1 else 0
                }
            
            patterns[metric_name] = seasonal
        
        return {
            'patterns': patterns,
            'analysis_timestamp': datetime.now().isoformat(),
            'pattern_count': len(patterns)
        }
    
    def _get_recommendations(self, likelihood: str) -> List[str]:
        recommendations = {
            'critical': [
                'Activate incident response team',
                'Isolate affected systems',
                'Engage security operations center',
                'Prepare for breach notification'
            ],
            'high': [
                'Increase monitoring frequency',
                'Review access controls',
                'Prepare incident response playbook',
                'Alert security team'
            ],
            'medium': [
                'Monitor threat indicators',
                'Review logs regularly',
                'Update security policies'
            ],
            'low': [
                'Continue routine monitoring',
                'Review security baseline'
            ]
        }
        return recommendations.get(likelihood, [])
    
    def get_forecast_summary(self) -> Dict:
        return {
            'total_forecasts': len(self.forecasts),
            'total_attack_predictions': len(self.attack_predictions),
            'total_anomaly_trends': len(self.anomaly_trends),
            'recent_forecasts': [asdict(f) for f in self.forecasts[-5:]] if self.forecasts else [],
            'recent_predictions': self.attack_predictions[-5:] if self.attack_predictions else [],
            'timestamp': datetime.now().isoformat()
        }

def asdict(obj):
    if hasattr(obj, '__dict__'):
        return obj.__dict__
    return {}
