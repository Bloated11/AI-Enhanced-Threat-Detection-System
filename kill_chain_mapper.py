import logging
from datetime import datetime
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class KillChainStage(Enum):
    RECONNAISSANCE = "Reconnaissance"
    INITIAL_ACCESS = "Initial Access"
    CREDENTIAL_ACCESS = "Credential Access"
    LATERAL_MOVEMENT = "Lateral Movement"
    DATA_EXFILTRATION = "Data Exfiltration"
    COMMAND_CONTROL = "Command & Control"
    PERSISTENCE = "Persistence"
    UNKNOWN = "Unknown"


class KillChainIndicator:
    RECONNAISSANCE_PATTERNS = {
        "port_scan": {
            "trigger": lambda traffic: traffic.get('unique_ports_accessed', 0) > 50,
            "confidence": 0.95,
            "description": "High number of unique ports accessed (typical port scanning behavior)"
        },
        "service_enumeration": {
            "trigger": lambda traffic: traffic.get('protocol_diversity', 0) > 0.8,
            "confidence": 0.85,
            "description": "Multiple protocol types accessed (service enumeration)"
        },
        "network_sweep": {
            "trigger": lambda traffic: traffic.get('unique_destinations', 0) > 100,
            "confidence": 0.90,
            "description": "Scanning multiple destination IPs (network sweep)"
        },
    }

    INITIAL_ACCESS_PATTERNS = {
        "brute_force": {
            "trigger": lambda traffic: traffic.get('failed_auth_attempts', 0) > 10,
            "confidence": 0.92,
            "description": "Multiple failed authentication attempts (brute force)"
        },
        "exploit_attempt": {
            "trigger": lambda traffic: traffic.get('anomaly_score', 0) > 0.85,
            "confidence": 0.88,
            "description": "High anomaly score indicating potential exploitation"
        },
        "phishing_download": {
            "trigger": lambda traffic: traffic.get('is_malware_download', False),
            "confidence": 0.90,
            "description": "Suspicious file download detected"
        },
    }

    CREDENTIAL_ACCESS_PATTERNS = {
        "credential_dumping": {
            "trigger": lambda traffic: traffic.get('lsass_access', False) or traffic.get('sams_access', False),
            "confidence": 0.95,
            "description": "Credential storage access (LSASS/SAM dump)"
        },
        "password_spray": {
            "trigger": lambda traffic: traffic.get('failed_auth_attempts', 0) > 5 and traffic.get('unique_target_accounts', 0) > 5,
            "confidence": 0.90,
            "description": "Multiple failed attempts across multiple accounts (password spray)"
        },
        "internal_recon": {
            "trigger": lambda traffic: traffic.get('is_internal_network', True) and traffic.get('anomaly_score', 0) > 0.65,
            "confidence": 0.80,
            "description": "Internal network reconnaissance activity"
        },
    }

    LATERAL_MOVEMENT_PATTERNS = {
        "internal_scanning": {
            "trigger": lambda traffic: traffic.get('is_internal_network', True) and traffic.get('unique_destinations', 0) > 20,
            "confidence": 0.88,
            "description": "Internal IP scanning (lateral movement reconnaissance)"
        },
        "psexec_activity": {
            "trigger": lambda traffic: traffic.get('uses_psexec', False) or (traffic.get('dst_port') == 445 and traffic.get('is_internal_network', True)),
            "confidence": 0.92,
            "description": "SMB/PsExec activity (lateral movement tool)"
        },
        "wmi_execution": {
            "trigger": lambda traffic: traffic.get('uses_wmi', False) or traffic.get('dst_port') == 135,
            "confidence": 0.85,
            "description": "WMI-based command execution attempt"
        },
    }

    DATA_EXFILTRATION_PATTERNS = {
        "large_volume_transfer": {
            "trigger": lambda traffic: traffic.get('bytes_transferred', 0) > 1000000,
            "confidence": 0.85,
            "description": "Large volume data transfer (potential exfiltration)"
        },
        "dns_tunneling": {
            "trigger": lambda traffic: traffic.get('dns_query_volume', 0) > 100 and traffic.get('dst_port') == 53,
            "confidence": 0.90,
            "description": "High-volume DNS queries (potential DNS tunneling)"
        },
        "unusual_protocol": {
            "trigger": lambda traffic: traffic.get('uses_uncommon_protocol', False),
            "confidence": 0.80,
            "description": "Uncommon protocol detected for data transfer"
        },
    }

    COMMAND_CONTROL_PATTERNS = {
        "beaconing": {
            "trigger": lambda traffic: traffic.get('regular_intervals', False) and traffic.get('same_external_destination', False),
            "confidence": 0.88,
            "description": "Regular outbound connections to same destination (beaconing)"
        },
        "suspicious_domain": {
            "trigger": lambda traffic: traffic.get('domain_reputation_score', 1.0) < 0.3,
            "confidence": 0.85,
            "description": "Connection to suspicious/malicious domain"
        },
    }

    PERSISTENCE_PATTERNS = {
        "scheduled_task": {
            "trigger": lambda traffic: traffic.get('scheduled_task_created', False),
            "confidence": 0.90,
            "description": "Suspicious scheduled task creation"
        },
        "registry_modification": {
            "trigger": lambda traffic: traffic.get('registry_modified', False),
            "confidence": 0.85,
            "description": "System registry modification detected"
        },
    }


class KillChainMapper:
    def __init__(self):
        self.stage_history = defaultdict(list)
        self.confidence_threshold = 0.70
        self.indicators = KillChainIndicator()

    def map_traffic_to_stages(self, traffic_record, anomaly_score=0.0):
        """
        Map traffic/alert to kill chain stages with confidence scores
        Returns: list of (stage, confidence, indicators)
        """
        mapped_stages = []
        traffic_with_context = self._enrich_traffic(traffic_record, anomaly_score)

        stage_patterns = {
            KillChainStage.RECONNAISSANCE: self.indicators.RECONNAISSANCE_PATTERNS,
            KillChainStage.INITIAL_ACCESS: self.indicators.INITIAL_ACCESS_PATTERNS,
            KillChainStage.CREDENTIAL_ACCESS: self.indicators.CREDENTIAL_ACCESS_PATTERNS,
            KillChainStage.LATERAL_MOVEMENT: self.indicators.LATERAL_MOVEMENT_PATTERNS,
            KillChainStage.DATA_EXFILTRATION: self.indicators.DATA_EXFILTRATION_PATTERNS,
            KillChainStage.COMMAND_CONTROL: self.indicators.COMMAND_CONTROL_PATTERNS,
            KillChainStage.PERSISTENCE: self.indicators.PERSISTENCE_PATTERNS,
        }

        for stage, patterns in stage_patterns.items():
            triggered_indicators = []
            confidence_scores = []

            for indicator_name, indicator_config in patterns.items():
                try:
                    if indicator_config["trigger"](traffic_with_context):
                        triggered_indicators.append({
                            "name": indicator_name,
                            "description": indicator_config["description"],
                            "confidence": indicator_config["confidence"]
                        })
                        confidence_scores.append(indicator_config["confidence"])
                except Exception as e:
                    logger.debug(f"Error checking indicator {indicator_name}: {e}")

            if triggered_indicators and confidence_scores:
                avg_confidence = sum(confidence_scores) / len(confidence_scores)
                if avg_confidence >= self.confidence_threshold:
                    mapped_stages.append({
                        "stage": stage.value,
                        "confidence": avg_confidence,
                        "indicators": triggered_indicators,
                        "timestamp": datetime.now().isoformat(),
                        "triggered_count": len(triggered_indicators)
                    })

                    self.stage_history[stage.value].append({
                        "timestamp": datetime.now(),
                        "confidence": avg_confidence,
                        "indicator_count": len(triggered_indicators)
                    })

        return mapped_stages if mapped_stages else [self._get_unknown_stage(traffic_with_context)]

    def _enrich_traffic(self, traffic_record, anomaly_score):
        """Enrich traffic with computed fields for pattern matching"""
        enriched = traffic_record.copy()
        enriched['anomaly_score'] = anomaly_score
        enriched['is_internal_network'] = self._is_internal_ip(traffic_record.get('dst_ip', ''))

        enriched['unique_ports_accessed'] = traffic_record.get('unique_dst_ports', 1)
        enriched['protocol_diversity'] = self._calculate_protocol_diversity(traffic_record)
        enriched['unique_destinations'] = traffic_record.get('unique_dst_ips', 1)
        enriched['failed_auth_attempts'] = traffic_record.get('auth_failures', 0)
        enriched['unique_target_accounts'] = traffic_record.get('unique_dst_accounts', 0)
        enriched['bytes_transferred'] = traffic_record.get('byte_count', 0)
        enriched['domain_reputation_score'] = traffic_record.get('domain_reputation', 1.0)

        enriched['lsass_access'] = traffic_record.get('process_name', '').lower() == 'lsass.exe'
        enriched['sams_access'] = 'SAM' in str(traffic_record.get('file_accessed', ''))
        enriched['uses_psexec'] = 'psexec' in str(traffic_record.get('tool_name', '')).lower()
        enriched['uses_wmi'] = traffic_record.get('dst_port') == 135
        enriched['dns_query_volume'] = traffic_record.get('dns_queries', 0)
        enriched['uses_uncommon_protocol'] = traffic_record.get('protocol', '').upper() not in ['TCP', 'UDP', 'ICMP']
        enriched['regular_intervals'] = traffic_record.get('interval_regular', False)
        enriched['same_external_destination'] = traffic_record.get('consistent_dst_ip', False)
        enriched['is_malware_download'] = traffic_record.get('is_malware', False)
        enriched['scheduled_task_created'] = 'scheduled' in str(traffic_record.get('event_type', '')).lower()
        enriched['registry_modified'] = 'registry' in str(traffic_record.get('event_type', '')).lower()

        return enriched

    def _is_internal_ip(self, ip_address):
        """Check if IP is private/internal"""
        if not ip_address:
            return False
        try:
            octets = list(map(int, ip_address.split('.')))
            if octets[0] == 10:
                return True
            if octets[0] == 172 and 16 <= octets[1] <= 31:
                return True
            if octets[0] == 192 and octets[1] == 168:
                return True
            if octets[0] == 127:
                return True
        except:
            pass
        return False

    def _calculate_protocol_diversity(self, traffic_record):
        """Calculate protocol diversity (0-1)"""
        protocols = traffic_record.get('protocols', ['TCP'])
        return len(set(protocols)) / 10.0 if protocols else 0.0

    def _get_unknown_stage(self, traffic_record):
        """Fallback for unclassified anomalies"""
        return {
            "stage": KillChainStage.UNKNOWN.value,
            "confidence": 0.0,
            "indicators": [{
                "name": "insufficient_indicators",
                "description": "Anomaly detected but kill chain stage unclear",
                "confidence": 0.0
            }],
            "timestamp": datetime.now().isoformat(),
            "triggered_count": 0
        }

    def get_attack_progression(self, alerts):
        """
        Analyze sequence of alerts to determine attack progression
        Returns ordered kill chain progression with confidence
        """
        stage_timeline = []

        for alert in alerts:
            traffic = alert if isinstance(alert, dict) else alert.__dict__
            stages = self.map_traffic_to_stages(traffic, traffic.get('anomaly_score', 0.0))

            for stage_info in stages:
                stage_timeline.append({
                    "stage": stage_info['stage'],
                    "confidence": stage_info['confidence'],
                    "timestamp": stage_info['timestamp'],
                    "triggered_count": stage_info['triggered_count']
                })

        stage_timeline.sort(key=lambda x: datetime.fromisoformat(x['timestamp']))

        unique_stages = []
        seen_stages = set()
        for entry in stage_timeline:
            if entry['stage'] not in seen_stages:
                unique_stages.append(entry)
                seen_stages.add(entry['stage'])

        return unique_stages

    def get_stage_summary(self):
        """Get statistical summary of detected kill chain stages"""
        summary = {}
        for stage, detections in self.stage_history.items():
            if detections:
                avg_confidence = sum(d['confidence'] for d in detections) / len(detections)
                summary[stage] = {
                    "detections": len(detections),
                    "avg_confidence": avg_confidence,
                    "first_seen": min(d['timestamp'] for d in detections).isoformat(),
                    "last_seen": max(d['timestamp'] for d in detections).isoformat()
                }
        return summary

    def estimate_attack_stage(self, alerts):
        """
        Estimate current stage of attack based on alert sequence
        Returns: (current_stage, progression_confidence, recommended_actions)
        """
        progression = self.get_attack_progression(alerts)

        if not progression:
            return KillChainStage.UNKNOWN.value, 0.0, []

        current_stage = progression[-1]['stage']
        progression_confidence = progression[-1]['confidence']

        recommended_actions = self._get_recommended_actions(current_stage)

        return current_stage, progression_confidence, recommended_actions

    def _get_recommended_actions(self, stage):
        """Get IR recommendations based on kill chain stage"""
        actions_map = {
            KillChainStage.RECONNAISSANCE.value: [
                "Monitor outbound connections for C2 beaconing",
                "Increase network monitoring sensitivity",
                "Review firewall logs for unusual port scanning"
            ],
            KillChainStage.INITIAL_ACCESS.value: [
                "Check for new user accounts/privilege escalation",
                "Review system logs for process execution anomalies",
                "Isolate compromised host if confirmed"
            ],
            KillChainStage.CREDENTIAL_ACCESS.value: [
                "Force password reset for affected accounts",
                "Review privileged account activity logs",
                "Enable enhanced authentication monitoring"
            ],
            KillChainStage.LATERAL_MOVEMENT.value: [
                "Segment network to prevent further lateral spread",
                "Monitor SMB/RDP traffic between systems",
                "Isolate affected network segment immediately"
            ],
            KillChainStage.DATA_EXFILTRATION.value: [
                "Block outbound connections from affected host",
                "Preserve evidence and begin forensics",
                "Escalate to executive incident response team"
            ],
            KillChainStage.COMMAND_CONTROL.value: [
                "Block C2 domains/IPs at firewall",
                "Terminate suspicious processes",
                "Preserve memory dump for malware analysis"
            ],
            KillChainStage.PERSISTENCE.value: [
                "Audit scheduled tasks and services",
                "Review system registry for modifications",
                "Reimage affected systems"
            ]
        }
        return actions_map.get(stage, ["Escalate to security team for manual investigation"])


class AttackTimeline:
    """Track attack evolution over time"""

    def __init__(self):
        self.events = []
        self.mapper = KillChainMapper()

    def add_alert(self, alert):
        """Add alert and update attack timeline"""
        self.events.append({
            "alert": alert,
            "timestamp": datetime.now(),
            "stages": self.mapper.map_traffic_to_stages(
                alert if isinstance(alert, dict) else alert.__dict__,
                alert.get('anomaly_score', 0.0) if isinstance(alert, dict) else getattr(alert, 'anomaly_score', 0.0)
            )
        })

    def get_timeline(self):
        """Get complete attack timeline"""
        return [
            {
                "timestamp": event["timestamp"].isoformat(),
                "stages": event["stages"],
                "alert_type": event["alert"].get('alert_type', 'Unknown') if isinstance(event["alert"], dict) else str(event["alert"])
            }
            for event in sorted(self.events, key=lambda e: e["timestamp"])
        ]

    def get_attack_narrative(self):
        """Generate human-readable attack narrative"""
        if not self.events:
            return "No attack activity detected"

        timeline = self.get_timeline()
        narrative = "**Attack Timeline:**\n"

        for i, event in enumerate(timeline, 1):
            timestamp = event['timestamp']
            stages = event['stages']
            if stages and stages[0]['stage'] != 'Unknown':
                stage = stages[0]['stage']
                confidence = stages[0]['confidence']
                narrative += f"{i}. [{timestamp}] {stage} (confidence: {confidence:.0%})\n"

        return narrative
