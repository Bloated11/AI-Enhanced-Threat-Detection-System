import logging
import numpy as np
from datetime import datetime
from typing import Dict, List, Tuple
from collections import defaultdict

logger = logging.getLogger(__name__)


class FeatureDeviation:
    """Measures how much a feature deviates from baseline"""

    def __init__(self, feature_name, baseline_mean, baseline_std):
        self.feature_name = feature_name
        self.baseline_mean = baseline_mean
        self.baseline_std = baseline_std
        self.deviations = []

    def calculate_zscore(self, current_value):
        """Calculate Z-score deviation"""
        if self.baseline_std == 0:
            return 0.0 if current_value == self.baseline_mean else 1.0

        zscore = (current_value - self.baseline_mean) / self.baseline_std
        return abs(zscore)

    def calculate_deviation_ratio(self, current_value):
        """Calculate percentage deviation from baseline"""
        if self.baseline_mean == 0:
            return 1.0 if current_value > 0 else 0.0

        ratio = abs(current_value - self.baseline_mean) / abs(self.baseline_mean)
        return min(ratio, 10.0)

    def add_observation(self, current_value):
        """Record deviation for this feature"""
        zscore = self.calculate_zscore(current_value)
        deviation_ratio = self.calculate_deviation_ratio(current_value)

        deviation_info = {
            "value": current_value,
            "zscore": zscore,
            "deviation_ratio": deviation_ratio,
            "baseline_mean": self.baseline_mean,
            "baseline_std": self.baseline_std,
            "timestamp": datetime.now().isoformat()
        }
        self.deviations.append(deviation_info)
        return deviation_info


class ExplainabilityEngine:
    """Explains why traffic was flagged as anomalous"""

    def __init__(self):
        self.feature_baselines = {}
        self.anomaly_explanations = []
        self.feature_importance_cache = defaultdict(lambda: defaultdict(float))

    def set_baseline(self, feature_name, mean, std, description=""):
        """Set baseline statistics for a feature"""
        self.feature_baselines[feature_name] = {
            "mean": mean,
            "std": std,
            "description": description,
            "updated_at": datetime.now().isoformat()
        }

    def explain_anomaly(self, traffic_record, anomaly_score, baseline_profiles=None):
        """
        Generate comprehensive explanation for why traffic is anomalous
        
        Returns: {
            "anomaly_score": float,
            "key_factors": list of (feature, deviation, impact),
            "feature_deviations": dict of feature -> deviation details,
            "confidence": float,
            "summary": str
        }
        """
        explanation = {
            "timestamp": datetime.now().isoformat(),
            "anomaly_score": anomaly_score,
            "key_factors": [],
            "feature_deviations": {},
            "confidence": 0.0,
            "summary": "",
            "model_confidence": anomaly_score
        }

        if not baseline_profiles:
            baseline_profiles = self._get_default_baselines()

        feature_impacts = []

        for feature_name, baseline in baseline_profiles.items():
            current_value = traffic_record.get(feature_name, baseline['mean'])

            deviation = FeatureDeviation(
                feature_name,
                baseline['mean'],
                baseline['std']
            )
            deviation_info = deviation.add_observation(current_value)
            zscore = deviation_info['zscore']

            if zscore > 0.5:
                impact_score = self._calculate_impact_score(zscore, anomaly_score)

                feature_impacts.append({
                    "feature": feature_name,
                    "current_value": current_value,
                    "baseline_mean": baseline['mean'],
                    "baseline_std": baseline['std'],
                    "zscore": zscore,
                    "deviation_ratio": deviation_info['deviation_ratio'],
                    "impact_score": impact_score,
                    "description": self._get_feature_description(feature_name, current_value, baseline['mean']),
                    "direction": "higher" if current_value > baseline['mean'] else "lower"
                })

                explanation["feature_deviations"][feature_name] = {
                    "value": current_value,
                    "baseline": baseline['mean'],
                    "zscore": zscore,
                    "deviation_ratio": deviation_info['deviation_ratio'],
                    "description": baseline.get('description', '')
                }

        feature_impacts.sort(key=lambda x: x['impact_score'], reverse=True)

        top_k = min(3, len(feature_impacts))
        explanation["key_factors"] = [
            {
                "feature": item["feature"],
                "description": item["description"],
                "impact": item["impact_score"],
                "current_value": item["current_value"],
                "baseline_value": item["baseline_mean"],
                "zscore": item["zscore"],
                "direction": item["direction"]
            }
            for item in feature_impacts[:top_k]
        ]

        explanation["confidence"] = min(1.0, anomaly_score * (1 + len(feature_impacts) * 0.1))
        explanation["summary"] = self._generate_summary(explanation["key_factors"], anomaly_score)

        self.anomaly_explanations.append(explanation)
        return explanation

    def _calculate_impact_score(self, zscore, anomaly_score):
        """Calculate how much this feature contributed to anomaly detection"""
        normalized_zscore = min(zscore / 3.0, 1.0)
        return normalized_zscore * anomaly_score

    def _get_default_baselines(self):
        """Provide default baselines for common network features"""
        return {
            "packet_size": {"mean": 512, "std": 256, "description": "Packet size in bytes"},
            "flow_rate": {"mean": 100, "std": 50, "description": "Packets per second"},
            "duration": {"mean": 5.0, "std": 3.0, "description": "Flow duration in seconds"},
            "entropy": {"mean": 5.5, "std": 1.0, "description": "Payload entropy (0-8 scale)"},
            "byte_count": {"mean": 5000, "std": 3000, "description": "Total bytes in flow"},
            "protocol_tcp": {"mean": 0.7, "std": 0.3, "description": "Fraction of TCP traffic"},
            "protocol_udp": {"mean": 0.3, "std": 0.3, "description": "Fraction of UDP traffic"},
            "unique_ports": {"mean": 3, "std": 2, "description": "Unique destination ports"},
        }

    def _get_feature_description(self, feature_name, current_value, baseline_mean):
        """Generate human-readable description of feature deviation"""
        descriptions = {
            "packet_size": f"Packet size is {current_value:.0f} bytes (baseline: {baseline_mean:.0f})",
            "flow_rate": f"Flow rate is {current_value:.0f} pps (baseline: {baseline_mean:.0f} pps)",
            "duration": f"Flow duration is {current_value:.1f}s (baseline: {baseline_mean:.1f}s)",
            "entropy": f"Payload entropy is {current_value:.1f} (baseline: {baseline_mean:.1f})",
            "byte_count": f"Total bytes transferred: {current_value:.0f} (baseline: {baseline_mean:.0f})",
            "protocol_tcp": f"TCP traffic ratio: {current_value:.0%} (baseline: {baseline_mean:.0%})",
            "protocol_udp": f"UDP traffic ratio: {current_value:.0%} (baseline: {baseline_mean:.0%})",
            "unique_ports": f"Accessing {current_value:.0f} unique ports (baseline: {baseline_mean:.0f})",
            "auth_failures": f"Authentication failures: {current_value:.0f} (baseline: {baseline_mean:.0f})",
            "payload_entropy": f"Suspicious payload entropy: {current_value:.2f} (baseline: {baseline_mean:.2f})",
        }
        return descriptions.get(feature_name, f"{feature_name}: {current_value}")

    def _generate_summary(self, key_factors, anomaly_score):
        """Generate human-readable summary of anomaly explanation"""
        if not key_factors:
            return f"Anomalous traffic detected (score: {anomaly_score:.0%})"

        factor_descriptions = []
        for factor in key_factors:
            factor_descriptions.append(f"• {factor['description']}")

        confidence_text = "High" if anomaly_score > 0.8 else "Medium" if anomaly_score > 0.6 else "Low"

        summary = f"Anomalous traffic detected ({confidence_text} confidence: {anomaly_score:.0%})\n"
        summary += "Top contributing factors:\n"
        summary += "\n".join(factor_descriptions)

        return summary

    def get_feature_importance(self, alerts, top_k=10):
        """
        Calculate feature importance across multiple anomalies
        Uses frequency and average impact score
        """
        feature_scores = defaultdict(lambda: {"count": 0, "total_impact": 0.0})

        for alert in alerts:
            if isinstance(alert, dict) and "key_factors" in alert:
                for factor in alert["key_factors"]:
                    feature_name = factor.get("feature", "unknown")
                    impact = factor.get("impact", 0.0)
                    feature_scores[feature_name]["count"] += 1
                    feature_scores[feature_name]["total_impact"] += impact

        feature_importance = []
        for feature_name, scores in feature_scores.items():
            avg_impact = scores["total_impact"] / scores["count"] if scores["count"] > 0 else 0
            feature_importance.append({
                "feature": feature_name,
                "frequency": scores["count"],
                "average_impact": avg_impact,
                "total_impact": scores["total_impact"],
                "importance_score": scores["count"] * avg_impact
            })

        feature_importance.sort(key=lambda x: x["importance_score"], reverse=True)
        return feature_importance[:top_k]

    def generate_explanation_report(self, alerts):
        """Generate comprehensive report of model explainability"""
        if not alerts:
            return {"error": "No alerts to analyze"}

        feature_importance = self.get_feature_importance(alerts)
        explanations_sample = self.anomaly_explanations[-5:] if self.anomaly_explanations else []

        anomaly_scores = []
        for alert in alerts:
            if isinstance(alert, dict):
                anomaly_scores.append(alert.get("anomaly_score", 0.0))

        report = {
            "timestamp": datetime.now().isoformat(),
            "total_alerts_analyzed": len(alerts),
            "average_anomaly_score": np.mean(anomaly_scores) if anomaly_scores else 0.0,
            "anomaly_score_std": np.std(anomaly_scores) if anomaly_scores else 0.0,
            "top_10_features": feature_importance,
            "recent_explanations": explanations_sample,
            "model_trustworthiness": self._calculate_trustworthiness(feature_importance),
            "recommendations": self._get_model_improvement_recommendations(feature_importance)
        }
        return report

    def _calculate_trustworthiness(self, feature_importance):
        """Calculate model trustworthiness based on feature importance distribution"""
        if not feature_importance:
            return 0.0

        total_importance = sum(f["importance_score"] for f in feature_importance)
        top_5_importance = sum(f["importance_score"] for f in feature_importance[:5])

        concentration = top_5_importance / total_importance if total_importance > 0 else 0
        trustworthiness = 1.0 - (concentration - 0.3) if concentration > 0.3 else 1.0

        return max(0.0, min(1.0, trustworthiness))

    def _get_model_improvement_recommendations(self, feature_importance):
        """Recommendations for improving model based on feature importance"""
        recommendations = []

        if not feature_importance:
            return ["Collect more diverse anomalies for better feature analysis"]

        top_feature = feature_importance[0]["feature"] if feature_importance else None

        if top_feature:
            recommendations.append(
                f"Consider engineering more features similar to '{top_feature}' "
                f"which explains {feature_importance[0]['average_impact']:.0%} of anomalies"
            )

        concentration = (feature_importance[0]["importance_score"] / 
                        sum(f["importance_score"] for f in feature_importance))

        if concentration > 0.5:
            recommendations.append(
                "Model relies heavily on one feature - consider diversifying feature set "
                "to improve robustness and avoid overfitting"
            )

        if len([f for f in feature_importance if f["frequency"] == 1]) > len(feature_importance) * 0.3:
            recommendations.append(
                "Many features trigger rarely - consider removing sparse features "
                "or collecting more data to improve statistical significance"
            )

        return recommendations

    def explain_batch_predictions(self, traffic_batch, predictions, baseline_profiles=None):
        """
        Explain multiple predictions at once
        Returns: list of explanations in order
        """
        explanations = []
        for traffic, anomaly_score in zip(traffic_batch, predictions):
            explanation = self.explain_anomaly(traffic, anomaly_score, baseline_profiles)
            explanations.append(explanation)
        return explanations

    def get_explanation_metrics(self):
        """Get metrics about explanation quality and coverage"""
        if not self.anomaly_explanations:
            return {
                "total_explanations": 0,
                "average_factors_per_explanation": 0,
                "average_anomaly_score": 0.0,
                "explanation_coverage": 0.0
            }

        total = len(self.anomaly_explanations)
        avg_factors = np.mean([len(e["key_factors"]) for e in self.anomaly_explanations])
        avg_score = np.mean([e["anomaly_score"] for e in self.anomaly_explanations])

        explanations_with_factors = sum(1 for e in self.anomaly_explanations if e["key_factors"])
        coverage = explanations_with_factors / total if total > 0 else 0

        return {
            "total_explanations": total,
            "average_factors_per_explanation": avg_factors,
            "average_anomaly_score": avg_score,
            "explanation_coverage": coverage,
            "high_confidence_explanations": sum(1 for e in self.anomaly_explanations if e["confidence"] > 0.8)
        }


class ShapleyValueApproximation:
    """
    Simplified SHAP-style feature contribution calculation
    Uses permutation importance approximation
    """

    def __init__(self, model, baseline_X):
        self.model = model
        self.baseline_X = baseline_X
        self.feature_names = None

    def calculate_shap_values(self, sample_x, num_permutations=10):
        """
        Approximate SHAP values through permutation sampling
        Lower computational cost than full SHAP
        """
        if self.feature_names is None:
            self.feature_names = [f"feature_{i}" for i in range(len(sample_x))]

        baseline_pred = self._predict_safe(self.baseline_X.mean(axis=0).reshape(1, -1))
        sample_pred = self._predict_safe(sample_x.reshape(1, -1))
        base_value = baseline_pred[0]
        model_output = sample_pred[0]

        shap_values = []

        for feature_idx in range(len(sample_x)):
            permutation_values = []

            for _ in range(num_permutations):
                permuted_x = sample_x.copy()
                permuted_x[feature_idx] = np.random.choice(self.baseline_X[:, feature_idx])
                permuted_pred = self._predict_safe(permuted_x.reshape(1, -1))
                permutation_values.append(permuted_pred[0])

            mean_permutation = np.mean(permutation_values)
            shap_value = model_output - mean_permutation
            shap_values.append(shap_value)

        return {
            "base_value": base_value,
            "model_output": model_output,
            "shap_values": shap_values,
            "feature_names": self.feature_names,
            "feature_contributions": [
                {
                    "feature": self.feature_names[i],
                    "value": sample_x[i],
                    "shap_value": shap_values[i],
                    "baseline_value": self.baseline_X[:, i].mean()
                }
                for i in range(len(sample_x))
            ]
        }

    def _predict_safe(self, x):
        """Safely predict with error handling"""
        try:
            if hasattr(self.model, 'predict'):
                return self.model.predict(x)
            elif hasattr(self.model, 'predict_proba'):
                return self.model.predict_proba(x)[:, 1]
            else:
                return np.array([0.5])
        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return np.array([0.5])
