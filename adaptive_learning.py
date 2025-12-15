import logging
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Dict, List, Tuple
import numpy as np

logger = logging.getLogger(__name__)


class FeedbackLabel:
    CONFIRMED_ANOMALY = "confirmed_anomaly"
    BENIGN = "benign"
    FALSE_POSITIVE = "false_positive"
    FALSE_NEGATIVE = "false_negative"


class AlertFeedback:
    def __init__(self, alert_id: str, label: str, notes: str = ""):
        self.alert_id = alert_id
        self.label = label
        self.notes = notes
        self.timestamp = datetime.now()


class AdaptiveLearningEngine:
    """Self-correcting detection system based on feedback"""

    def __init__(self):
        self.feedback_history = []
        self.threshold_adjustments = defaultdict(list)
        self.model_accuracy = {
            "precision": 0.85,
            "recall": 0.80,
            "false_positive_rate": 0.15
        }
        self.retraining_needed = False
        self.last_adaptation = datetime.now()

    def submit_feedback(self, feedback: AlertFeedback) -> Dict:
        """Record user feedback on alert"""
        self.feedback_history.append(feedback)
        adjustment = self._calculate_adjustment(feedback.label)
        self.retraining_needed = True
        
        logger.info(f"Feedback: {feedback.alert_id} -> {feedback.label}")
        return {
            "feedback_count": len(self.feedback_history),
            "adjustment": adjustment,
            "label": feedback.label
        }

    def _calculate_adjustment(self, label: str) -> float:
        """Calculate threshold adjustment factor"""
        adjustments = {
            FeedbackLabel.CONFIRMED_ANOMALY: 1.0,
            FeedbackLabel.BENIGN: -0.3,
            FeedbackLabel.FALSE_POSITIVE: -0.5,
            FeedbackLabel.FALSE_NEGATIVE: 0.3
        }
        return adjustments.get(label, 0.0)

    def get_adaptive_thresholds(self, base: float = 0.65) -> Dict:
        """Calculate adaptive thresholds from feedback"""
        if len(self.feedback_history) < 10:
            return {"anomaly_threshold": base, "confidence": 0.3}

        stats = self._feedback_stats()
        fp_rate = stats["false_positive_rate"]
        fn_rate = stats["false_negative_rate"]

        adjusted = base
        if fp_rate > 0.20:
            adjusted += 0.05
        if fn_rate > 0.15:
            adjusted -= 0.03

        return {
            "anomaly_threshold": max(0.5, min(0.9, adjusted)),
            "base_threshold": base,
            "fp_rate": fp_rate,
            "fn_rate": fn_rate,
            "feedback_count": len(self.feedback_history)
        }

    def _feedback_stats(self) -> Dict:
        """Analyze feedback statistics"""
        tp = sum(1 for f in self.feedback_history if f.label == FeedbackLabel.CONFIRMED_ANOMALY)
        fp = sum(1 for f in self.feedback_history if f.label == FeedbackLabel.FALSE_POSITIVE)
        fn = sum(1 for f in self.feedback_history if f.label == FeedbackLabel.FALSE_NEGATIVE)
        tn = sum(1 for f in self.feedback_history if f.label == FeedbackLabel.BENIGN)

        fp_rate = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fn_rate = fn / (fn + tp) if (fn + tp) > 0 else 0.0

        return {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "false_positive_rate": fp_rate,
            "false_negative_rate": fn_rate,
            "precision": tp / (tp + fp) if (tp + fp) > 0 else 0.0,
            "recall": tp / (tp + fn) if (tp + fn) > 0 else 0.0
        }

    def should_retrain(self) -> Tuple[bool, str]:
        """Check if retraining needed"""
        if not self.retraining_needed:
            return False, "No feedback"
        if len(self.feedback_history) < 20:
            return False, f"Need 20+ feedback (have {len(self.feedback_history)})"
        return True, "Sufficient feedback for retraining"

    def get_summary(self) -> Dict:
        """Learning summary"""
        stats = self._feedback_stats()
        should_retrain, reason = self.should_retrain()
        return {
            "feedback_count": len(self.feedback_history),
            "statistics": stats,
            "should_retrain": should_retrain,
            "adaptive_thresholds": self.get_adaptive_thresholds()
        }
