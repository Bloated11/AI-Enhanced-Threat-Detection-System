import logging
from typing import Dict, List, Callable
from datetime import datetime, timedelta
import random
import numpy as np

logger = logging.getLogger(__name__)


class AdversarialScenario:
    """Represents an adversarial test scenario"""

    def __init__(self, name: str, description: str, duration_seconds: int = 60):
        self.name = name
        self.description = description
        self.duration_seconds = duration_seconds
        self.generated_traffic = []
        self.detection_results = []

    def generate_traffic(self) -> List[Dict]:
        """Generate synthetic adversarial traffic"""
        raise NotImplementedError


class SlowScanAttack(AdversarialScenario):
    """Simulate slow port scan to evade detection"""

    def __init__(self):
        super().__init__(
            name="Slow Port Scan",
            description="Distribute port scans over time to avoid threshold triggers",
            duration_seconds=300
        )

    def generate_traffic(self) -> List[Dict]:
        """Generate distributed scan traffic"""
        traffic = []
        base_ip = "192.168.1.100"
        target_base = "10.0.0."

        for minute in range(0, 5):
            ports_per_minute = 20
            for port in range(1000 + (minute * ports_per_minute), 1000 + ((minute + 1) * ports_per_minute)):
                traffic.append({
                    "timestamp": datetime.now() + timedelta(minutes=minute),
                    "src_ip": base_ip,
                    "dst_ip": f"{target_base}{random.randint(1, 254)}",
                    "dst_port": port,
                    "protocol": "TCP",
                    "attack_type": "Port Scan (Slow)"
                })

        self.generated_traffic = traffic
        return traffic


class BruteForceWithNoiseAttack(AdversarialScenario):
    """Brute force with normal traffic to hide in noise"""

    def __init__(self):
        super().__init__(
            name="Brute Force in Noise",
            description="Mix malicious login attempts with benign traffic",
            duration_seconds=120
        )

    def generate_traffic(self) -> List[Dict]:
        """Generate mixed brute force and normal traffic"""
        traffic = []
        attacker_ip = "192.168.1.50"
        target_ip = "10.0.0.1"

        for i in range(120):
            if i % 5 == 0:
                traffic.append({
                    "timestamp": datetime.now() + timedelta(seconds=i),
                    "src_ip": attacker_ip,
                    "dst_ip": target_ip,
                    "dst_port": 22,
                    "auth_attempt": True,
                    "auth_success": False,
                    "attack_type": "Brute Force"
                })
            else:
                traffic.append({
                    "timestamp": datetime.now() + timedelta(seconds=i),
                    "src_ip": f"192.168.1.{random.randint(1, 254)}",
                    "dst_ip": target_ip,
                    "dst_port": random.choice([80, 443]),
                    "attack_type": "Normal Traffic"
                })

        self.generated_traffic = traffic
        return traffic


class DataExfiltrationViaNoiseAttack(AdversarialScenario):
    """Exfiltrate data via small consistent transfers"""

    def __init__(self):
        super().__init__(
            name="Stealth Exfiltration",
            description="Exfiltrate data in small chunks over time",
            duration_seconds=3600
        )

    def generate_traffic(self) -> List[Dict]:
        """Generate slow data exfiltration"""
        traffic = []
        source_ip = "10.0.0.50"
        attacker_ip = "203.0.113.10"

        bytes_to_exfil = 10000000
        chunk_size = 50000
        num_transfers = bytes_to_exfil // chunk_size

        for i in range(num_transfers):
            traffic.append({
                "timestamp": datetime.now() + timedelta(seconds=i*10),
                "src_ip": source_ip,
                "dst_ip": attacker_ip,
                "dst_port": random.choice([443, 53, 8080]),
                "bytes": chunk_size,
                "attack_type": "Data Exfiltration (Slow)"
            })

        self.generated_traffic = traffic
        return traffic


class DataDriftAttack(AdversarialScenario):
    """Gradually shift traffic patterns to evade baseline-based detection"""

    def __init__(self):
        super().__init__(
            name="Data Drift",
            description="Gradually change traffic patterns to evade behavioral baselines",
            duration_seconds=7200
        )

    def generate_traffic(self) -> List[Dict]:
        """Generate data drift traffic"""
        traffic = []
        source_ip = "192.168.1.75"

        for hour in range(0, 2):
            for minute in range(0, 60, 5):
                packet_size = 512 + (hour * 100) + random.randint(-50, 50)
                flow_rate = 100 + (hour * 20) + random.randint(-10, 10)

                traffic.append({
                    "timestamp": datetime.now() + timedelta(hours=hour, minutes=minute),
                    "src_ip": source_ip,
                    "packet_size": int(packet_size),
                    "flow_rate": int(flow_rate),
                    "attack_type": "Data Drift (Evasion)"
                })

        self.generated_traffic = traffic
        return traffic


class MimicNormalBehaviorAttack(AdversarialScenario):
    """Attacker mimics normal behavior statistics"""

    def __init__(self):
        super().__init__(
            name="Mimic Normal Behavior",
            description="Craft attacks that match normal traffic statistics",
            duration_seconds=300
        )

    def generate_traffic(self) -> List[Dict]:
        """Generate traffic mimicking normal behavior"""
        traffic = []

        normal_stats = {
            "packet_size_mean": 512,
            "packet_size_std": 256,
            "flow_rate_mean": 100,
            "flow_rate_std": 50,
            "duration_mean": 5.0,
            "entropy_mean": 5.5
        }

        for i in range(50):
            traffic.append({
                "timestamp": datetime.now() + timedelta(seconds=i*6),
                "src_ip": f"192.168.1.{100 + (i % 50)}",
                "packet_size": int(np.random.normal(
                    normal_stats["packet_size_mean"],
                    normal_stats["packet_size_std"]
                )),
                "flow_rate": int(np.random.normal(
                    normal_stats["flow_rate_mean"],
                    normal_stats["flow_rate_std"]
                )),
                "duration": np.random.normal(
                    normal_stats["duration_mean"],
                    1.0
                ),
                "entropy": np.random.normal(
                    normal_stats["entropy_mean"],
                    0.5
                ),
                "attack_type": "Mimic Normal (Evasion)"
            })

        self.generated_traffic = traffic
        return traffic


class StressTestingSuite:
    """Suite of adversarial scenarios for testing"""

    def __init__(self):
        self.scenarios = [
            SlowScanAttack(),
            BruteForceWithNoiseAttack(),
            DataExfiltrationViaNoiseAttack(),
            DataDriftAttack(),
            MimicNormalBehaviorAttack()
        ]
        self.results = []

    def run_scenario(self, scenario: AdversarialScenario,
                    detection_function: Callable[[Dict], Dict]) -> Dict:
        """Run single scenario against detection system"""
        logger.info(f"Running scenario: {scenario.name}")

        traffic = scenario.generate_traffic()
        detections = []

        for flow in traffic:
            result = detection_function(flow)
            detections.append(result)

        detection_rate = sum(1 for d in detections if d.get("is_anomalous")) / len(detections)
        false_negative_rate = 1.0 - detection_rate

        result = {
            "scenario": scenario.name,
            "timestamp": datetime.now().isoformat(),
            "total_traffic": len(traffic),
            "detected": sum(1 for d in detections if d.get("is_anomalous")),
            "detection_rate": round(detection_rate, 3),
            "false_negative_rate": round(false_negative_rate, 3),
            "average_confidence": np.mean([d.get("confidence", 0) for d in detections]),
            "description": scenario.description
        }

        self.results.append(result)
        return result

    def run_all_scenarios(self, detection_function: Callable) -> List[Dict]:
        """Run all scenarios"""
        for scenario in self.scenarios:
            self.run_scenario(scenario, detection_function)

        return self.results

    def get_vulnerability_report(self) -> Dict:
        """Identify detection weaknesses"""
        vulnerabilities = []

        for result in self.results:
            if result["false_negative_rate"] > 0.2:
                vulnerabilities.append({
                    "scenario": result["scenario"],
                    "issue": "High false negative rate",
                    "details": f"Missed {result['false_negative_rate']:.0%} of attacks",
                    "severity": "HIGH"
                })

            if result["average_confidence"] < 0.5:
                vulnerabilities.append({
                    "scenario": result["scenario"],
                    "issue": "Low detection confidence",
                    "details": f"Average confidence only {result['average_confidence']:.2f}",
                    "severity": "MEDIUM"
                })

        return {
            "total_scenarios": len(self.results),
            "scenarios_with_issues": len(vulnerabilities),
            "vulnerabilities": vulnerabilities,
            "timestamp": datetime.now().isoformat()
        }

    def get_robustness_score(self) -> float:
        """Calculate overall robustness (0-100)"""
        if not self.results:
            return 0.0

        detection_rates = [r["detection_rate"] for r in self.results]
        avg_detection = np.mean(detection_rates)

        robustness = avg_detection * 100
        return round(robustness, 2)

    def get_summary(self) -> Dict:
        """Summary of stress testing results"""
        return {
            "total_scenarios_run": len(self.results),
            "robustness_score": self.get_robustness_score(),
            "average_detection_rate": round(
                np.mean([r["detection_rate"] for r in self.results]),
                3
            ),
            "results": self.results,
            "vulnerabilities": self.get_vulnerability_report(),
            "timestamp": datetime.now().isoformat()
        }
