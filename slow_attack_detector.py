import logging
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Dict, List, Optional
import numpy as np

logger = logging.getLogger(__name__)


class LongTermBaseline:
    """Maintains long-term baseline for detecting gradual deviations"""

    def __init__(self, window_hours: int = 24):
        self.window_hours = window_hours
        self.baselines = {}
        self.historical_data = defaultdict(list)

    def add_metric(self, metric_name: str, value: float, timestamp: datetime = None):
        """Add metric observation"""
        if timestamp is None:
            timestamp = datetime.now()

        if metric_name not in self.historical_data:
            self.historical_data[metric_name] = []

        self.historical_data[metric_name].append({
            "value": value,
            "timestamp": timestamp
        })

        self._update_baseline(metric_name)

    def _update_baseline(self, metric_name: str):
        """Update baseline for metric"""
        if metric_name not in self.historical_data:
            return

        cutoff = datetime.now() - timedelta(hours=self.window_hours)
        recent_data = [
            d for d in self.historical_data[metric_name]
            if d["timestamp"] > cutoff
        ]

        if len(recent_data) < 5:
            return

        values = [d["value"] for d in recent_data]
        self.baselines[metric_name] = {
            "mean": np.mean(values),
            "std": np.std(values),
            "min": np.min(values),
            "max": np.max(values),
            "updated_at": datetime.now().isoformat()
        }

    def get_baseline(self, metric_name: str) -> Optional[Dict]:
        """Get current baseline for metric"""
        return self.baselines.get(metric_name)

    def calculate_deviation(self, metric_name: str, current_value: float) -> Dict:
        """Calculate deviation from baseline"""
        baseline = self.get_baseline(metric_name)
        if not baseline:
            return {"deviation": 0, "severity": "unknown"}

        mean = baseline["mean"]
        std = baseline["std"]

        if std == 0:
            deviation_zscore = 0 if current_value == mean else float('inf')
        else:
            deviation_zscore = abs((current_value - mean) / std)

        deviation_pct = ((current_value - mean) / mean * 100) if mean != 0 else 0

        severity = self._severity_from_zscore(deviation_zscore)

        return {
            "deviation_zscore": deviation_zscore,
            "deviation_pct": deviation_pct,
            "current_value": current_value,
            "baseline_mean": mean,
            "severity": severity
        }

    def _severity_from_zscore(self, zscore: float) -> str:
        """Map Z-score to severity"""
        if zscore > 3.0:
            return "critical"
        elif zscore > 2.0:
            return "high"
        elif zscore > 1.5:
            return "medium"
        else:
            return "low"


class SlowAttackDetector:
    """
    Detects low-and-slow attacks by analyzing cumulative deviations
    Looks for subtle patterns that accumulate over hours/days
    """

    def __init__(self):
        self.baselines = LongTermBaseline(window_hours=24)
        self.anomaly_accumulator = defaultdict(lambda: {"score": 0, "events": [], "last_alert": None})
        self.cumulative_threshold = 5.0
        self.alert_cooldown_minutes = 60

    def analyze_traffic_pattern(self, src_ip: str, metrics: Dict) -> Optional[Dict]:
        """
        Analyze traffic for slow anomalies
        Metrics should include: unique_destinations, unique_ports, byte_rate, etc.
        """
        alerts = []

        for metric_name, value in metrics.items():
            self.baselines.add_metric(f"{src_ip}_{metric_name}", value)

            deviation = self.baselines.calculate_deviation(f"{src_ip}_{metric_name}", value)

            if deviation["severity"] in ["high", "critical"]:
                self.anomaly_accumulator[src_ip]["score"] += deviation["deviation_zscore"]
                self.anomaly_accumulator[src_ip]["events"].append({
                    "timestamp": datetime.now().isoformat(),
                    "metric": metric_name,
                    "deviation": deviation
                })

                if self._should_alert(src_ip):
                    alert = self._generate_alert(src_ip)
                    if alert:
                        alerts.append(alert)

        return alerts[0] if alerts else None

    def _should_alert(self, src_ip: str) -> bool:
        """Check if should generate alert"""
        accumulator = self.anomaly_accumulator[src_ip]

        if accumulator["score"] < self.cumulative_threshold:
            return False

        if accumulator["last_alert"]:
            cooldown_expired = (
                datetime.now() - accumulator["last_alert"]
            ) > timedelta(minutes=self.alert_cooldown_minutes)
            if not cooldown_expired:
                return False

        return True

    def _generate_alert(self, src_ip: str) -> Dict:
        """Generate alert for detected slow attack"""
        accumulator = self.anomaly_accumulator[src_ip]

        event_count = len(accumulator["events"])
        recent_events = accumulator["events"][-5:]

        alert = {
            "type": "slow_attack",
            "src_ip": src_ip,
            "cumulative_score": accumulator["score"],
            "event_count": event_count,
            "recent_deviations": recent_events,
            "description": f"Suspicious gradual behavior from {src_ip} " +
                          f"({event_count} deviation events over time)",
            "timestamp": datetime.now().isoformat(),
            "severity": self._score_severity(accumulator["score"])
        }

        accumulator["last_alert"] = datetime.now()

        logger.warning(f"Slow attack detected from {src_ip}: score={accumulator['score']:.2f}")

        return alert

    def _score_severity(self, cumulative_score: float) -> str:
        """Map cumulative score to severity"""
        if cumulative_score > 20:
            return "CRITICAL"
        elif cumulative_score > 15:
            return "HIGH"
        elif cumulative_score > 10:
            return "MEDIUM"
        elif cumulative_score > 5:
            return "LOW"
        else:
            return "INFO"

    def detect_entropy_creep(self, src_ip: str, destination_ips: List[str]) -> Optional[Dict]:
        """
        Detect gradual increase in destination entropy (indicator of lateral movement)
        """
        current_entropy = self._calculate_entropy(destination_ips)
        self.baselines.add_metric(f"{src_ip}_entropy", current_entropy)

        deviation = self.baselines.calculate_deviation(f"{src_ip}_entropy", current_entropy)

        if deviation["severity"] in ["high", "critical"]:
            self.anomaly_accumulator[src_ip]["score"] += 2.0

            if self._should_alert(src_ip):
                return {
                    "type": "entropy_creep",
                    "src_ip": src_ip,
                    "current_entropy": current_entropy,
                    "baseline_entropy": deviation["baseline_mean"],
                    "deviation": deviation["deviation_pct"],
                    "description": "Gradual increase in destination diversity (lateral movement indicator)",
                    "timestamp": datetime.now().isoformat()
                }

        return None

    def _calculate_entropy(self, values: List[str]) -> float:
        """Calculate Shannon entropy of list"""
        from collections import Counter
        import math

        if not values:
            return 0.0

        counts = Counter(values)
        total = len(values)
        entropy = 0.0

        for count in counts.values():
            probability = count / total
            entropy -= probability * math.log2(probability)

        return entropy

    def detect_cumulative_bandwidth(self, src_ip: str, byte_transfers: List[float]) -> Optional[Dict]:
        """Detect gradual bandwidth accumulation"""
        if not byte_transfers:
            return None

        cumulative_bytes = sum(byte_transfers)
        daily_average = cumulative_bytes / max(1, len(byte_transfers))

        self.baselines.add_metric(f"{src_ip}_daily_bandwidth", daily_average)

        deviation = self.baselines.calculate_deviation(f"{src_ip}_daily_bandwidth", daily_average)

        if deviation["deviation_pct"] > 500:
            return {
                "type": "bandwidth_accumulation",
                "src_ip": src_ip,
                "total_bytes": cumulative_bytes,
                "daily_average": daily_average,
                "baseline_average": deviation["baseline_mean"],
                "increase_pct": deviation["deviation_pct"],
                "description": "Significant data exfiltration accumulation detected",
                "timestamp": datetime.now().isoformat(),
                "severity": "HIGH" if deviation["deviation_pct"] > 1000 else "MEDIUM"
            }

        return None

    def get_accumulator_status(self, src_ip: str) -> Dict:
        """Get current status of anomaly accumulator for IP"""
        acc = self.anomaly_accumulator.get(src_ip, {"score": 0, "events": []})
        return {
            "src_ip": src_ip,
            "cumulative_score": acc["score"],
            "event_count": len(acc["events"]),
            "last_alert": acc["last_alert"].isoformat() if acc["last_alert"] else None,
            "recent_events": acc["events"][-10:]
        }

    def reset_accumulator(self, src_ip: str):
        """Reset accumulator for IP"""
        if src_ip in self.anomaly_accumulator:
            self.anomaly_accumulator[src_ip] = {"score": 0, "events": [], "last_alert": None}
