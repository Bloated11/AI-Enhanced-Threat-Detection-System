import logging
from datetime import datetime
from enum import Enum
from typing import Dict, List, Tuple
from dataclasses import dataclass

logger = logging.getLogger(__name__)


class DetectionType(Enum):
    ML_BASED = "Machine Learning"
    RULE_BASED = "Rule-Based"
    HYBRID = "Hybrid (ML + Rules)"


class DetectionConfidence(Enum):
    LOW = 0.3
    MEDIUM = 0.6
    HIGH = 0.8
    CRITICAL = 0.95


@dataclass
class DetectionResult:
    """Unified detection result from hybrid engine"""
    is_anomalous: bool
    confidence: float
    detection_type: DetectionType
    ml_score: float
    rule_score: float
    triggered_rules: List[str]
    explanation: str
    timestamp: str


class SecurityRule:
    """Individual security rule for rule-based detection"""

    def __init__(self, rule_id: str, name: str, description: str, rule_func, confidence: float = 0.8):
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.rule_func = rule_func
        self.confidence = confidence
        self.triggered_count = 0
        self.last_triggered = None

    def evaluate(self, traffic_record: Dict) -> Tuple[bool, float]:
        """Evaluate rule against traffic record"""
        try:
            result = self.rule_func(traffic_record)
            if result:
                self.triggered_count += 1
                self.last_triggered = datetime.now()
                return True, self.confidence
            return False, 0.0
        except Exception as e:
            logger.debug(f"Error evaluating rule {self.rule_id}: {e}")
            return False, 0.0

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "confidence": self.confidence,
            "triggered_count": self.triggered_count,
            "last_triggered": self.last_triggered.isoformat() if self.last_triggered else None
        }


class RuleBasedDetector:
    """Rule-based threat detection engine"""

    def __init__(self):
        self.rules = {}
        self._initialize_default_rules()

    def _initialize_default_rules(self):
        """Initialize standard security rules"""

        self.add_rule(SecurityRule(
            "port_scan_detection",
            "Port Scanning Activity",
            "Detects port scanning behavior (multiple ports from single source)",
            lambda t: t.get('unique_dst_ports', 0) > 50,
            confidence=0.90
        ))

        self.add_rule(SecurityRule(
            "brute_force_detection",
            "Brute Force Attack",
            "Detects multiple failed authentication attempts",
            lambda t: t.get('failed_auth_count', 0) > 10,
            confidence=0.92
        ))

        self.add_rule(SecurityRule(
            "suspicious_packet_size",
            "Suspicious Packet Size",
            "Detects unusually large or small packets",
            lambda t: (t.get('packet_size', 0) > 65000) or (t.get('packet_size', 0) < 40 and t.get('protocol', '') == 'TCP'),
            confidence=0.75
        ))

        self.add_rule(SecurityRule(
            "high_entropy_payload",
            "High Entropy Payload",
            "Detects possibly encrypted/encoded malicious payload",
            lambda t: t.get('entropy', 0) > 7.0,
            confidence=0.80
        ))

        self.add_rule(SecurityRule(
            "dns_tunneling",
            "DNS Tunneling",
            "Detects DNS-based data exfiltration",
            lambda t: t.get('dns_query_count', 0) > 100 and t.get('dst_port', 0) == 53,
            confidence=0.85
        ))

        self.add_rule(SecurityRule(
            "suspicious_user_agent",
            "Suspicious User Agent",
            "Detects known malicious user agents",
            lambda t: self._is_suspicious_user_agent(t.get('user_agent', '')),
            confidence=0.80
        ))

        self.add_rule(SecurityRule(
            "internal_ip_scanning",
            "Internal IP Scanning",
            "Detects scanning of internal IP ranges",
            lambda t: self._is_internal_scan(t),
            confidence=0.88
        ))

        self.add_rule(SecurityRule(
            "data_exfiltration",
            "Data Exfiltration",
            "Detects large outbound data transfers",
            lambda t: t.get('outbound_bytes', 0) > 10000000 and t.get('is_external', False),
            confidence=0.85
        ))

        self.add_rule(SecurityRule(
            "sql_injection_attempt",
            "SQL Injection Attempt",
            "Detects SQL injection patterns in payload",
            lambda t: self._has_sql_injection_payload(t.get('payload', '')),
            confidence=0.90
        ))

        self.add_rule(SecurityRule(
            "command_injection",
            "Command Injection",
            "Detects command injection attempts",
            lambda t: self._has_command_injection_payload(t.get('payload', '')),
            confidence=0.88
        ))

        self.add_rule(SecurityRule(
            "rapid_connections",
            "Rapid Connection Attempts",
            "Detects rapid connection attempts suggesting scanning",
            lambda t: t.get('connections_per_second', 0) > 100,
            confidence=0.80
        ))

        self.add_rule(SecurityRule(
            "known_malicious_ip",
            "Known Malicious IP",
            "Detects connections to known malicious IPs",
            lambda t: t.get('dst_ip') in self._get_malicious_ips(),
            confidence=0.95
        ))

        self.add_rule(SecurityRule(
            "c2_beaconing",
            "C2 Beaconing",
            "Detects command & control beaconing patterns",
            lambda t: self._is_c2_beaconing(t),
            confidence=0.85
        ))

        logger.info(f"Initialized {len(self.rules)} security rules")

    def add_rule(self, rule: SecurityRule):
        """Add custom rule to detector"""
        self.rules[rule.rule_id] = rule
        logger.debug(f"Added rule: {rule.name}")

    def detect(self, traffic_record: Dict) -> Tuple[bool, float, List[str]]:
        """
        Run all rules against traffic record
        Returns: (is_anomalous, confidence_score, triggered_rules)
        """
        triggered_rules = []
        confidence_scores = []

        for rule_id, rule in self.rules.items():
            is_triggered, confidence = rule.evaluate(traffic_record)
            if is_triggered:
                triggered_rules.append(rule_id)
                confidence_scores.append(confidence)

        if not confidence_scores:
            return False, 0.0, []

        avg_confidence = sum(confidence_scores) / len(confidence_scores)
        max_confidence = max(confidence_scores)

        final_confidence = (avg_confidence + max_confidence) / 2

        return len(triggered_rules) > 0, final_confidence, triggered_rules

    def get_rule_descriptions(self, rule_ids: List[str]) -> Dict:
        """Get descriptions for triggered rules"""
        descriptions = {}
        for rule_id in rule_ids:
            if rule_id in self.rules:
                rule = self.rules[rule_id]
                descriptions[rule_id] = {
                    "name": rule.name,
                    "description": rule.description,
                    "confidence": rule.confidence
                }
        return descriptions

    def _is_suspicious_user_agent(self, user_agent: str) -> bool:
        """Check if user agent is suspicious"""
        malicious_patterns = [
            'sqlmap',
            'nikto',
            'nmap',
            'masscan',
            'zap',
            'acunetix',
            'nessus',
            'qualys'
        ]
        return any(pattern in user_agent.lower() for pattern in malicious_patterns)

    def _is_internal_scan(self, traffic: Dict) -> bool:
        """Detect internal IP scanning"""
        dst_ip = traffic.get('dst_ip', '')
        if not dst_ip:
            return False

        internal_ranges = [
            '10.',
            '172.16.',
            '172.17.',
            '172.18.',
            '172.19.',
            '172.20.',
            '172.21.',
            '172.22.',
            '172.23.',
            '172.24.',
            '172.25.',
            '172.26.',
            '172.27.',
            '172.28.',
            '172.29.',
            '172.30.',
            '172.31.',
            '192.168.'
        ]

        is_internal = any(dst_ip.startswith(range_prefix) for range_prefix in internal_ranges)
        is_scanning = traffic.get('unique_dst_ips', 0) > 20 or traffic.get('unique_dst_ports', 0) > 50

        return is_internal and is_scanning

    def _has_sql_injection_payload(self, payload: str) -> bool:
        """Detect SQL injection patterns"""
        sql_patterns = [
            "' or '1'='1",
            "union select",
            "drop table",
            "exec(",
            "execute(",
            "script>alert"
        ]
        return any(pattern in payload.lower() for pattern in sql_patterns)

    def _has_command_injection_payload(self, payload: str) -> bool:
        """Detect command injection patterns"""
        command_patterns = [
            "; cat ",
            "; ls ",
            "| whoami",
            "`whoami`",
            "$(whoami)",
            "&& cmd",
            "| powershell"
        ]
        return any(pattern in payload.lower() for pattern in command_patterns)

    def _get_malicious_ips(self) -> set:
        """Get known malicious IPs (stub)"""
        return set()

    def _is_c2_beaconing(self, traffic: Dict) -> bool:
        """Detect C2 beaconing patterns"""
        has_regular_intervals = traffic.get('regular_connection_intervals', False)
        has_consistent_destination = traffic.get('consistent_external_destination', False)
        is_suspicious_port = traffic.get('dst_port') in [4444, 8888, 12345, 443, 8080]

        return has_regular_intervals and has_consistent_destination and is_suspicious_port


class HybridDetectionEngine:
    """
    Combines ML-based and rule-based detection
    Correlates results for improved accuracy
    """

    def __init__(self, ml_model=None):
        self.ml_model = ml_model
        self.rule_detector = RuleBasedDetector()
        self.detections = []
        self.ml_threshold = 0.65
        self.rule_threshold = 0.70

    def detect(self, traffic_record: Dict, ml_score: float = None) -> DetectionResult:
        """
        Hybrid detection combining ML and rules
        
        Confidence levels:
        - Both ML and Rules trigger → HIGH (0.90)
        - Only Rules trigger (high conf) → MEDIUM (0.70)
        - Only ML trigger (high score) → MEDIUM (0.70)
        - One triggers (low conf) → LOW (0.40)
        """
        timestamp = datetime.now().isoformat()

        if ml_score is None and self.ml_model:
            try:
                ml_score = self._get_ml_score(traffic_record)
            except Exception as e:
                logger.debug(f"ML scoring failed: {e}")
                ml_score = 0.0

        ml_detected = ml_score >= self.ml_threshold if ml_score else False

        rule_detected, rule_confidence, triggered_rules = self.rule_detector.detect(traffic_record)

        is_anomalous, final_confidence, detection_type = self._correlate_results(
            ml_detected, ml_score or 0.0,
            rule_detected, rule_confidence,
            triggered_rules
        )

        triggered_rule_names = self.rule_detector.get_rule_descriptions(triggered_rules)

        explanation = self._generate_explanation(
            ml_detected, rule_detected,
            ml_score or 0.0, rule_confidence,
            triggered_rule_names, is_anomalous
        )

        result = DetectionResult(
            is_anomalous=is_anomalous,
            confidence=final_confidence,
            detection_type=detection_type,
            ml_score=ml_score or 0.0,
            rule_score=rule_confidence,
            triggered_rules=triggered_rules,
            explanation=explanation,
            timestamp=timestamp
        )

        self.detections.append(result)
        return result

    def _get_ml_score(self, traffic_record: Dict) -> float:
        """Get ML model anomaly score"""
        if not self.ml_model:
            return 0.0

        try:
            if hasattr(self.ml_model, 'predict_proba'):
                proba = self.ml_model.predict_proba([traffic_record])
                return float(proba[0][1]) if len(proba[0]) > 1 else 0.0
            elif hasattr(self.ml_model, 'decision_function'):
                score = self.ml_model.decision_function([traffic_record])
                return max(0.0, min(1.0, (float(score[0]) + 1) / 2))
        except Exception as e:
            logger.debug(f"ML scoring error: {e}")

        return 0.0

    def _correlate_results(self, ml_detected: bool, ml_score: float,
                          rule_detected: bool, rule_score: float,
                          triggered_rules: List[str]) -> Tuple[bool, float, DetectionType]:
        """
        Correlate ML and rule results
        Returns: (is_anomalous, confidence, detection_type)
        """

        if ml_detected and rule_detected:
            confidence = (ml_score + rule_score) / 2
            confidence = min(1.0, confidence * 1.1)
            return True, confidence, DetectionType.HYBRID

        elif ml_detected and not rule_detected:
            if ml_score > 0.80:
                return True, ml_score * 0.9, DetectionType.ML_BASED
            else:
                return False, ml_score * 0.5, DetectionType.ML_BASED

        elif rule_detected and not ml_detected:
            if rule_score > 0.75:
                return True, rule_score * 0.9, DetectionType.RULE_BASED
            else:
                return False, rule_score * 0.5, DetectionType.RULE_BASED

        else:
            return False, 0.0, DetectionType.ML_BASED

    def _generate_explanation(self, ml_detected: bool, rule_detected: bool,
                             ml_score: float, rule_score: float,
                             rule_descriptions: Dict, is_anomalous: bool) -> str:
        """Generate explanation for detection result"""

        explanation_parts = []

        if ml_detected:
            explanation_parts.append(f"ML model detected anomaly (score: {ml_score:.0%})")

        if rule_detected:
            rule_names = [desc['name'] for desc in rule_descriptions.values()]
            explanation_parts.append(f"Rules triggered: {', '.join(rule_names)}")

        if ml_detected and rule_detected:
            explanation_parts.insert(0, "High confidence detection - Multiple systems agree")

        if not is_anomalous and (ml_detected or rule_detected):
            explanation_parts.append("(Below threshold - flagged for review but not escalated)")

        if not explanation_parts:
            explanation_parts.append("No anomalies detected")

        return " | ".join(explanation_parts)

    def get_detection_statistics(self) -> Dict:
        """Get statistics about hybrid detection engine"""
        if not self.detections:
            return {
                "total_detections": 0,
                "ml_only": 0,
                "rule_only": 0,
                "hybrid": 0,
                "anomalies_detected": 0,
                "false_positives": 0
            }

        total = len(self.detections)
        ml_only = sum(1 for d in self.detections if d.detection_type == DetectionType.ML_BASED)
        rule_only = sum(1 for d in self.detections if d.detection_type == DetectionType.RULE_BASED)
        hybrid = sum(1 for d in self.detections if d.detection_type == DetectionType.HYBRID)
        anomalies = sum(1 for d in self.detections if d.is_anomalous)

        return {
            "total_detections": total,
            "ml_only": ml_only,
            "rule_only": rule_only,
            "hybrid": hybrid,
            "anomalies_detected": anomalies,
            "average_confidence": sum(d.confidence for d in self.detections) / total if total > 0 else 0,
            "ml_vs_rule_agreement": hybrid / total if total > 0 else 0
        }

    def list_rules(self) -> List[Dict]:
        """List all active rules"""
        return [rule.to_dict() for rule in self.rule_detector.rules.values()]

    def add_custom_rule(self, rule_id: str, name: str, description: str, rule_func, confidence: float = 0.80):
        """Add custom security rule"""
        rule = SecurityRule(rule_id, name, description, rule_func, confidence)
        self.rule_detector.add_rule(rule)
        logger.info(f"Added custom rule: {name}")

    def detection_to_dict(self, detection: DetectionResult) -> Dict:
        """Convert detection result to dictionary"""
        return {
            "is_anomalous": detection.is_anomalous,
            "confidence": detection.confidence,
            "detection_type": detection.detection_type.value,
            "ml_score": detection.ml_score,
            "rule_score": detection.rule_score,
            "triggered_rules": detection.triggered_rules,
            "explanation": detection.explanation,
            "timestamp": detection.timestamp,
            "rule_descriptions": self.rule_detector.get_rule_descriptions(detection.triggered_rules)
        }
