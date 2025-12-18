"""
Comprehensive severity assessment and performance metrics
Consolidates alert scoring, detection metrics, latency tracking, and alert volume analysis
"""
import logging
from enum import Enum
from typing import Dict, List
from datetime import datetime, timedelta
import numpy as np

logger = logging.getLogger(__name__)


class Severity(Enum):
    """Severity levels for security events"""
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1


class SeverityScorer:
    """Multi-dimensional severity assessment for security alerts"""

    def __init__(self):
        self.target_sensitivity = {
            "admin_account": 1.0,
            "database_server": 0.95,
            "web_server": 0.75,
            "user_workstation": 0.5,
            "unknown": 0.6
        }

    def calculate_score(self, alert: Dict) -> Dict:
        """
        Calculate comprehensive severity score (0-100)
        
        Factors:
        - Detection confidence (40%)
        - Attack stage progression (30%)
        - Target sensitivity (20%)
        - Repetition/persistence (10%)
        """
        confidence_component = self._score_detection_confidence(alert) * 0.40
        stage_component = self._score_attack_stage(alert) * 0.30
        target_component = self._score_target_sensitivity(alert) * 0.20
        repetition_component = self._score_repetition(alert) * 0.10

        risk_score = confidence_component + stage_component + target_component + repetition_component
        risk_score = max(0, min(100, risk_score))

        severity = self._score_to_severity(risk_score)

        return {
            "risk_score": round(risk_score, 2),
            "severity": severity,
            "confidence_component": round(confidence_component, 2),
            "stage_component": round(stage_component, 2),
            "target_component": round(target_component, 2),
            "repetition_component": round(repetition_component, 2),
            "timestamp": datetime.now().isoformat()
        }

    def _score_detection_confidence(self, alert: Dict) -> float:
        """Score based on detection confidence (0-100)"""
        anomaly_score = alert.get("anomaly_score", 0.5)
        detection_type = alert.get("detection_type", "unknown")

        base_score = anomaly_score * 100

        type_multipliers = {
            "Hybrid (ML + Rules)": 1.2,
            "Machine Learning": 1.0,
            "Rule-Based": 0.9,
            "unknown": 0.8
        }

        multiplier = type_multipliers.get(detection_type, 0.8)
        score = min(100, base_score * multiplier)
        return score

    def _score_attack_stage(self, alert: Dict) -> float:
        """Score based on attack kill chain stage (0-100)"""
        stage = alert.get("kill_chain_stage", "Unknown")

        stage_severity = {
            "Data Exfiltration": 100,
            "Command & Control": 95,
            "Persistence": 90,
            "Lateral Movement": 85,
            "Credential Access": 80,
            "Initial Access": 75,
            "Reconnaissance": 60,
            "Unknown": 50
        }

        return stage_severity.get(stage, 50)

    def _score_target_sensitivity(self, alert: Dict) -> float:
        """Score based on target asset sensitivity (0-100)"""
        dst_ip = alert.get("dst_ip", "unknown")
        dst_port = alert.get("dst_port", 0)

        if any(part in dst_ip for part in ["10.", "172.", "192.168."]):
            if dst_port in [22, 3389, 1433, 3306, 5432]:
                return 100
            elif dst_port in [80, 443, 8080]:
                return 75
            else:
                return 60
        else:
            if dst_port in [22, 3389]:
                return 95
            else:
                return 50

    def _score_repetition(self, alert: Dict) -> float:
        """Score based on repetition and persistence (0-100)"""
        occurrence_count = alert.get("occurrence_count", 1)
        time_span_minutes = alert.get("time_span_minutes", 1)

        if occurrence_count == 1:
            return 40

        frequency = occurrence_count / max(1, time_span_minutes)

        if frequency > 10:
            return 100
        elif frequency > 5:
            return 80
        elif frequency > 2:
            return 60
        else:
            return 40

    def _score_to_severity(self, risk_score: float) -> str:
        """Convert risk score to severity level"""
        if risk_score >= 80:
            return "CRITICAL"
        elif risk_score >= 60:
            return "HIGH"
        elif risk_score >= 40:
            return "MEDIUM"
        elif risk_score >= 20:
            return "LOW"
        else:
            return "INFO"

    def batch_score_alerts(self, alerts: List[Dict]) -> List[Dict]:
        """Score multiple alerts"""
        return [self.calculate_score(alert) for alert in alerts]

    def get_severity_distribution(self, scored_alerts: List[Dict]) -> Dict:
        """Get distribution of severity levels"""
        distribution = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }

        for alert in scored_alerts:
            severity = alert.get("severity", "INFO")
            if severity in distribution:
                distribution[severity] += 1

        total = sum(distribution.values())
        percentages = {
            sev: (count / total * 100) if total > 0 else 0
            for sev, count in distribution.items()
        }

        return {
            "counts": distribution,
            "percentages": percentages,
            "total_alerts": total
        }

    def get_top_risks(self, scored_alerts: List[Dict], limit: int = 10) -> List[Dict]:
        """Get top risk alerts"""
        sorted_alerts = sorted(
            scored_alerts,
            key=lambda x: x.get("risk_score", 0),
            reverse=True
        )
        return sorted_alerts[:limit]

    def risk_heat_map(self, scored_alerts: List[Dict]) -> Dict:
        """Generate risk heatmap by severity"""
        heatmap = {
            "timestamp": datetime.now().isoformat(),
            "critical_count": sum(1 for a in scored_alerts if a.get("severity") == "CRITICAL"),
            "high_count": sum(1 for a in scored_alerts if a.get("severity") == "HIGH"),
            "medium_count": sum(1 for a in scored_alerts if a.get("severity") == "MEDIUM"),
            "average_risk_score": sum(a.get("risk_score", 0) for a in scored_alerts) / len(scored_alerts) if scored_alerts else 0
        }
        return heatmap


class DetectionMetrics:
    """Track and calculate detection performance metrics"""

    def __init__(self):
        self.true_positives = 0
        self.false_positives = 0
        self.true_negatives = 0
        self.false_negatives = 0
        self.detection_latencies = []
        self.alert_timestamps = []

    def record_detection(self, is_anomalous: bool, was_anomalous: bool,
                        detection_latency_ms: float):
        """Record detection result"""
        if is_anomalous and was_anomalous:
            self.true_positives += 1
        elif is_anomalous and not was_anomalous:
            self.false_positives += 1
        elif not is_anomalous and not was_anomalous:
            self.true_negatives += 1
        else:
            self.false_negatives += 1

        self.detection_latencies.append(detection_latency_ms)
        self.alert_timestamps.append(datetime.now())

    def calculate_precision(self) -> float:
        """True Positives / (True Positives + False Positives)"""
        denominator = self.true_positives + self.false_positives
        if denominator == 0:
            return 0.0
        return self.true_positives / denominator

    def calculate_recall(self) -> float:
        """True Positives / (True Positives + False Negatives)"""
        denominator = self.true_positives + self.false_negatives
        if denominator == 0:
            return 0.0
        return self.true_positives / denominator

    def calculate_f1_score(self) -> float:
        """Harmonic mean of precision and recall"""
        precision = self.calculate_precision()
        recall = self.calculate_recall()

        if precision + recall == 0:
            return 0.0

        return 2 * (precision * recall) / (precision + recall)

    def calculate_specificity(self) -> float:
        """True Negatives / (True Negatives + False Positives)"""
        denominator = self.true_negatives + self.false_positives
        if denominator == 0:
            return 0.0
        return self.true_negatives / denominator

    def calculate_false_positive_rate(self) -> float:
        """False Positives / (False Positives + True Negatives)"""
        denominator = self.false_positives + self.true_negatives
        if denominator == 0:
            return 0.0
        return self.false_positives / denominator

    def calculate_false_negative_rate(self) -> float:
        """False Negatives / (False Negatives + True Positives)"""
        denominator = self.false_negatives + self.true_positives
        if denominator == 0:
            return 0.0
        return self.false_negatives / denominator

    def calculate_accuracy(self) -> float:
        """(TP + TN) / Total"""
        total = self.true_positives + self.false_positives + self.true_negatives + self.false_negatives
        if total == 0:
            return 0.0
        return (self.true_positives + self.true_negatives) / total

    def get_confusion_matrix(self) -> Dict:
        """Return confusion matrix"""
        return {
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "false_negatives": self.false_negatives,
            "total": self.true_positives + self.false_positives + self.true_negatives + self.false_negatives
        }

    def get_all_metrics(self) -> Dict:
        """Get all metrics at once"""
        return {
            "precision": round(self.calculate_precision(), 4),
            "recall": round(self.calculate_recall(), 4),
            "f1_score": round(self.calculate_f1_score(), 4),
            "accuracy": round(self.calculate_accuracy(), 4),
            "specificity": round(self.calculate_specificity(), 4),
            "false_positive_rate": round(self.calculate_false_positive_rate(), 4),
            "false_negative_rate": round(self.calculate_false_negative_rate(), 4),
            "confusion_matrix": self.get_confusion_matrix()
        }


class LatencyMetrics:
    """Track detection and processing latency"""

    def __init__(self):
        self.end_to_end_latencies = []
        self.detection_latencies = []
        self.correlation_latencies = []
        self.response_latencies = []

    def record_end_to_end(self, latency_ms: float):
        """Record full pipeline latency"""
        self.end_to_end_latencies.append(latency_ms)

    def record_detection(self, latency_ms: float):
        """Record detection latency"""
        self.detection_latencies.append(latency_ms)

    def record_correlation(self, latency_ms: float):
        """Record correlation latency"""
        self.correlation_latencies.append(latency_ms)

    def record_response(self, latency_ms: float):
        """Record response action latency"""
        self.response_latencies.append(latency_ms)

    def get_latency_stats(self) -> Dict:
        """Get latency statistics"""
        def stats_for_list(latencies):
            if not latencies:
                return {"min": 0, "max": 0, "mean": 0, "median": 0, "p95": 0, "p99": 0}
            return {
                "min": float(np.min(latencies)),
                "max": float(np.max(latencies)),
                "mean": float(np.mean(latencies)),
                "median": float(np.median(latencies)),
                "p95": float(np.percentile(latencies, 95)),
                "p99": float(np.percentile(latencies, 99))
            }

        return {
            "end_to_end": stats_for_list(self.end_to_end_latencies),
            "detection": stats_for_list(self.detection_latencies),
            "correlation": stats_for_list(self.correlation_latencies),
            "response": stats_for_list(self.response_latencies),
            "samples": {
                "end_to_end": len(self.end_to_end_latencies),
                "detection": len(self.detection_latencies),
                "correlation": len(self.correlation_latencies),
                "response": len(self.response_latencies)
            }
        }


class AlertVolumeMetrics:
    """Track alert volume reduction and correlation efficiency"""

    def __init__(self):
        self.raw_alerts = 0
        self.deduplicated_alerts = 0
        self.correlated_incidents = 0
        self.alert_history = []

    def record_raw_alert(self):
        """Record raw detected alert"""
        self.raw_alerts += 1

    def record_deduplicated(self):
        """Record deduplicated alert"""
        self.deduplicated_alerts += 1

    def record_incident(self):
        """Record correlated incident"""
        self.correlated_incidents += 1

    def record_alert(self, alert: Dict):
        """Record alert for history tracking"""
        self.alert_history.append({
            "timestamp": datetime.now(),
            "alert": alert
        })

    def calculate_alert_reduction_ratio(self) -> float:
        """Ratio of final alerts to raw alerts"""
        if self.raw_alerts == 0:
            return 0.0
        return self.deduplicated_alerts / self.raw_alerts

    def calculate_incident_consolidation_ratio(self) -> float:
        """Ratio of incidents to deduplicated alerts"""
        if self.deduplicated_alerts == 0:
            return 0.0
        return self.correlated_incidents / self.deduplicated_alerts

    def calculate_total_reduction(self) -> float:
        """Total reduction from raw to incidents"""
        if self.raw_alerts == 0:
            return 0.0
        return self.correlated_incidents / self.raw_alerts

    def get_alert_volume_summary(self) -> Dict:
        """Summary of alert volume processing"""
        return {
            "raw_alerts": self.raw_alerts,
            "deduplicated_alerts": self.deduplicated_alerts,
            "final_incidents": self.correlated_incidents,
            "alert_reduction_ratio": round(self.calculate_alert_reduction_ratio(), 2),
            "consolidation_ratio": round(self.calculate_incident_consolidation_ratio(), 2),
            "total_reduction": round(self.calculate_total_reduction(), 2),
            "reduction_percentage": f"{(1 - self.calculate_total_reduction()) * 100:.1f}%"
        }

    def get_alerts_per_hour(self) -> float:
        """Calculate alert throughput"""
        if not self.alert_history:
            return 0.0

        time_span = self.alert_history[-1]["timestamp"] - self.alert_history[0]["timestamp"]
        if time_span.total_seconds() == 0:
            return 0.0

        hours = time_span.total_seconds() / 3600
        return len(self.alert_history) / hours


class SystemPerformanceMetrics:
    """Overall system performance tracking and analysis"""

    def __init__(self):
        self.detection_metrics = DetectionMetrics()
        self.latency_metrics = LatencyMetrics()
        self.alert_metrics = AlertVolumeMetrics()
        self.start_time = datetime.now()

    def get_comprehensive_report(self) -> Dict:
        """Generate comprehensive performance report"""
        uptime = datetime.now() - self.start_time
        uptime_hours = uptime.total_seconds() / 3600

        return {
            "timestamp": datetime.now().isoformat(),
            "uptime_hours": round(uptime_hours, 2),
            "detection_metrics": self.detection_metrics.get_all_metrics(),
            "latency_metrics": self.latency_metrics.get_latency_stats(),
            "alert_volume": self.alert_metrics.get_alert_volume_summary(),
            "alert_throughput_per_hour": round(self.alert_metrics.get_alerts_per_hour(), 2),
            "recommendations": self._generate_recommendations()
        }

    def _generate_recommendations(self) -> List[str]:
        """Generate improvement recommendations based on metrics"""
        recommendations = []

        fpr = self.detection_metrics.calculate_false_positive_rate()
        if fpr > 0.15:
            recommendations.append("FPR high - consider increasing anomaly threshold")

        fnr = self.detection_metrics.calculate_false_negative_rate()
        if fnr > 0.10:
            recommendations.append("FNR high - consider lowering anomaly threshold")

        latency_stats = self.latency_metrics.get_latency_stats()
        if latency_stats["detection"]["p99"] > 1000:
            recommendations.append("Detection latency high - optimize feature extraction")

        reduction = self.alert_metrics.calculate_total_reduction()
        if reduction > 0.9:
            recommendations.append("Excellent alert reduction - maintain current correlation settings")

        return recommendations
