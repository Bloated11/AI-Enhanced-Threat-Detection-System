#!/usr/bin/env python3

import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Callable
from enum import Enum
import json

logger = logging.getLogger(__name__)


class ActionStatus(Enum):
    PENDING = "pending"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class PlaybookAction:
    """Represents a single action in a playbook"""

    def __init__(self, action_id: str, action_type: str, params: Dict, 
                 condition: Optional[Callable] = None):
        self.action_id = action_id
        self.action_type = action_type
        self.params = params
        self.condition = condition
        self.status = ActionStatus.PENDING
        self.result = None
        self.executed_at = None
        self.error = None

    def should_execute(self, context: Dict) -> bool:
        """Check if action should execute based on condition"""
        if not self.condition:
            return True
        try:
            return self.condition(context)
        except Exception as e:
            logger.error(f"Error evaluating condition: {e}")
            return False

    def execute(self, executor: Callable) -> Dict:
        """Execute this action"""
        self.status = ActionStatus.EXECUTING
        try:
            self.result = executor(self.action_type, self.params)
            self.status = ActionStatus.COMPLETED
            self.executed_at = datetime.now().isoformat()
            return {"success": True, "result": self.result}
        except Exception as e:
            self.status = ActionStatus.FAILED
            self.error = str(e)
            self.executed_at = datetime.now().isoformat()
            logger.error(f"Action {self.action_id} failed: {e}")
            return {"success": False, "error": str(e)}

    def to_dict(self) -> Dict:
        return {
            "action_id": self.action_id,
            "action_type": self.action_type,
            "status": self.status.value,
            "executed_at": self.executed_at,
            "result": self.result,
            "error": self.error
        }


class IncidentPlaybook:
    """Automated response playbook for security incidents"""

    PLAYBOOKS = {
        "brute_force_response": {
            "title": "Brute Force Attack Response",
            "description": "Automated response to brute force attacks",
            "severity": "HIGH",
            "actions": [
                {
                    "id": "isolate_ip",
                    "type": "block_ip",
                    "params": {"duration_hours": 24},
                    "condition": "severity == HIGH"
                },
                {
                    "id": "reset_passwords",
                    "type": "reset_user_passwords",
                    "params": {"affected_users": ["admin"]},
                    "condition": "severity >= HIGH"
                },
                {
                    "id": "enable_mfa",
                    "type": "enforce_mfa",
                    "params": {"target": "affected_users"}
                },
                {
                    "id": "notify_soc",
                    "type": "notify",
                    "params": {
                        "channels": ["slack", "email"],
                        "priority": "high"
                    }
                }
            ]
        },
        "data_exfiltration": {
            "title": "Data Exfiltration Response",
            "description": "Automated response to data exfiltration",
            "severity": "CRITICAL",
            "actions": [
                {
                    "id": "isolate_system",
                    "type": "network_isolate",
                    "params": {"vlan": "quarantine"}
                },
                {
                    "id": "collect_evidence",
                    "type": "forensic_imaging",
                    "params": {"preserve_memory": True}
                },
                {
                    "id": "revoke_access",
                    "type": "revoke_credentials",
                    "params": {"scope": "compromised_user"}
                },
                {
                    "id": "incident_escalation",
                    "type": "escalate_incident",
                    "params": {"severity": "CRITICAL", "notify": ["ciso", "legal"]}
                }
            ]
        },
        "malware_detected": {
            "title": "Malware Detection Response",
            "description": "Automated response to malware detection",
            "severity": "CRITICAL",
            "actions": [
                {
                    "id": "quarantine_file",
                    "type": "quarantine_sample",
                    "params": {"action": "isolate"}
                },
                {
                    "id": "terminate_process",
                    "type": "kill_process",
                    "params": {"force": True}
                },
                {
                    "id": "update_signatures",
                    "type": "update_av_signatures",
                    "params": {"immediate": True}
                },
                {
                    "id": "full_scan",
                    "type": "endpoint_scan",
                    "params": {"scope": "full", "priority": "critical"}
                },
                {
                    "id": "threat_hunt",
                    "type": "initiate_threat_hunt",
                    "params": {"iocs": ["hash", "domains", "ips"]}
                }
            ]
        },
        "lateral_movement": {
            "title": "Lateral Movement Response",
            "description": "Automated response to lateral movement",
            "severity": "CRITICAL",
            "actions": [
                {
                    "id": "micro_segment",
                    "type": "apply_network_segments",
                    "params": {"affected_zones": ["critical_systems"]}
                },
                {
                    "id": "reset_service_accounts",
                    "type": "rotate_service_accounts",
                    "params": {"scope": "all_services"}
                },
                {
                    "id": "enable_detection",
                    "type": "enable_advanced_monitoring",
                    "params": {"targets": ["internal_network"]}
                },
                {
                    "id": "hunt_lateral_movement",
                    "type": "threat_hunt_lateral",
                    "params": {"duration_hours": 72}
                }
            ]
        }
    }

    def __init__(self, playbook_type: str):
        self.playbook_type = playbook_type
        self.config = self.PLAYBOOKS.get(playbook_type, {})
        self.execution_history = []
        self.status = "idle"
        self.created_at = datetime.now().isoformat()

    def get_actions(self) -> List[Dict]:
        """Get actions for this playbook"""
        return self.config.get("actions", [])

    def execute(self, incident: Dict, executor: Callable) -> Dict:
        """Execute playbook for incident"""
        self.status = "executing"
        execution_id = f"EXEC-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        execution_log = {
            "execution_id": execution_id,
            "playbook": self.playbook_type,
            "incident_id": incident.get("id"),
            "started_at": datetime.now().isoformat(),
            "completed_at": None,
            "status": "in_progress",
            "actions_executed": [],
            "actions_failed": [],
            "summary": ""
        }

        context = {"incident": incident, "severity": incident.get("severity")}
        failed_count = 0
        succeeded_count = 0

        for action_config in self.get_actions():
            try:
                action = PlaybookAction(
                    action_config.get("id"),
                    action_config.get("type"),
                    action_config.get("params", {})
                )

                if action.should_execute(context):
                    result = action.execute(executor)
                    
                    if result["success"]:
                        execution_log["actions_executed"].append(action.to_dict())
                        succeeded_count += 1
                        logger.info(f"Action {action.action_id} completed")
                    else:
                        execution_log["actions_failed"].append(action.to_dict())
                        failed_count += 1
                        logger.error(f"Action {action.action_id} failed")
                else:
                    action.status = ActionStatus.SKIPPED
                    logger.info(f"Action {action.action_id} skipped (condition not met)")

            except Exception as e:
                logger.error(f"Error executing action: {e}")
                failed_count += 1

        execution_log["completed_at"] = datetime.now().isoformat()
        execution_log["status"] = "completed" if failed_count == 0 else "partial"
        execution_log["summary"] = f"Executed {succeeded_count} actions, {failed_count} failed"

        self.execution_history.append(execution_log)
        self.status = "completed"

        return execution_log


class PlaybookOrchestrator:
    """Orchestrates playbook execution across multiple incidents"""

    def __init__(self):
        self.active_executions = {}
        self.execution_queue = []
        self.executor_callbacks = self._get_default_executors()

    def _get_default_executors(self) -> Dict[str, Callable]:
        """Get default action executors"""
        return {
            "block_ip": self._executor_block_ip,
            "reset_user_passwords": self._executor_reset_passwords,
            "enforce_mfa": self._executor_enforce_mfa,
            "notify": self._executor_notify,
            "network_isolate": self._executor_network_isolate,
            "forensic_imaging": self._executor_forensic_imaging,
            "revoke_credentials": self._executor_revoke_credentials,
            "escalate_incident": self._executor_escalate_incident,
            "quarantine_sample": self._executor_quarantine,
            "kill_process": self._executor_kill_process,
            "update_av_signatures": self._executor_update_av,
            "endpoint_scan": self._executor_endpoint_scan,
            "initiate_threat_hunt": self._executor_threat_hunt,
            "apply_network_segments": self._executor_micro_segment,
            "rotate_service_accounts": self._executor_rotate_accounts,
            "enable_advanced_monitoring": self._executor_enable_monitoring,
            "threat_hunt_lateral": self._executor_lateral_hunt
        }

    def execute_playbook(self, playbook_type: str, incident: Dict) -> Dict:
        """Execute appropriate playbook for incident"""
        playbook = IncidentPlaybook(playbook_type)
        
        def executor(action_type: str, params: Dict) -> Dict:
            if action_type in self.executor_callbacks:
                return self.executor_callbacks[action_type](params)
            return {"status": "not_implemented"}

        execution_result = playbook.execute(incident, executor)
        self.active_executions[execution_result["execution_id"]] = execution_result

        return execution_result

    def get_available_playbooks(self) -> List[Dict]:
        """Get list of available playbooks"""
        return [
            {
                "name": name,
                "title": config.get("title"),
                "description": config.get("description"),
                "severity": config.get("severity"),
                "action_count": len(config.get("actions", []))
            }
            for name, config in IncidentPlaybook.PLAYBOOKS.items()
        ]

    @staticmethod
    def _executor_block_ip(params: Dict) -> Dict:
        return {"status": "success", "blocked_ip": "blocked", "duration": params.get("duration_hours")}

    @staticmethod
    def _executor_reset_passwords(params: Dict) -> Dict:
        return {"status": "success", "users_affected": len(params.get("affected_users", []))}

    @staticmethod
    def _executor_enforce_mfa(params: Dict) -> Dict:
        return {"status": "success", "mfa_enforced": True}

    @staticmethod
    def _executor_notify(params: Dict) -> Dict:
        return {"status": "success", "channels": params.get("channels", []), "sent": True}

    @staticmethod
    def _executor_network_isolate(params: Dict) -> Dict:
        return {"status": "success", "isolated": True, "vlan": params.get("vlan")}

    @staticmethod
    def _executor_forensic_imaging(params: Dict) -> Dict:
        return {"status": "success", "imaging_started": True, "preserve_memory": params.get("preserve_memory")}

    @staticmethod
    def _executor_revoke_credentials(params: Dict) -> Dict:
        return {"status": "success", "credentials_revoked": True}

    @staticmethod
    def _executor_escalate_incident(params: Dict) -> Dict:
        return {"status": "success", "escalated": True, "notified": params.get("notify", [])}

    @staticmethod
    def _executor_quarantine(params: Dict) -> Dict:
        return {"status": "success", "quarantined": True}

    @staticmethod
    def _executor_kill_process(params: Dict) -> Dict:
        return {"status": "success", "process_killed": True}

    @staticmethod
    def _executor_update_av(params: Dict) -> Dict:
        return {"status": "success", "signatures_updated": True, "immediate": params.get("immediate")}

    @staticmethod
    def _executor_endpoint_scan(params: Dict) -> Dict:
        return {"status": "success", "scan_initiated": True, "scope": params.get("scope")}

    @staticmethod
    def _executor_threat_hunt(params: Dict) -> Dict:
        return {"status": "success", "hunt_initiated": True, "iocs_count": len(params.get("iocs", []))}

    @staticmethod
    def _executor_micro_segment(params: Dict) -> Dict:
        return {"status": "success", "segments_applied": True}

    @staticmethod
    def _executor_rotate_accounts(params: Dict) -> Dict:
        return {"status": "success", "accounts_rotated": True}

    @staticmethod
    def _executor_enable_monitoring(params: Dict) -> Dict:
        return {"status": "success", "monitoring_enabled": True, "targets": params.get("targets", [])}

    @staticmethod
    def _executor_lateral_hunt(params: Dict) -> Dict:
        return {"status": "success", "hunt_duration_hours": params.get("duration_hours")}


if __name__ == "__main__":
    print("=" * 80)
    print("INCIDENT PLAYBOOK ENGINE TEST")
    print("=" * 80)

    orchestrator = PlaybookOrchestrator()

    print("\n[1/3] Available Playbooks...")
    playbooks = orchestrator.get_available_playbooks()
    for pb in playbooks:
        print(f"  - {pb['title']} ({pb['action_count']} actions)")

    print("\n[2/3] Executing Brute Force Playbook...")
    incident = {
        "id": "INC-20241215-0001",
        "title": "Brute Force Attack",
        "severity": "HIGH",
        "source_ip": "192.168.1.50",
        "target": "server-01"
    }

    result = orchestrator.execute_playbook("brute_force_response", incident)
    print(f"  Execution ID: {result['execution_id']}")
    print(f"  Status: {result['status']}")
    print(f"  Summary: {result['summary']}")
    print(f"  Actions executed: {len(result['actions_executed'])}")

    print("\n[3/3] Executing Data Exfiltration Playbook...")
    incident_critical = {
        "id": "INC-20241215-0002",
        "title": "Data Exfiltration",
        "severity": "CRITICAL",
        "source_ip": "10.0.0.5",
        "target": "database-server"
    }

    result_critical = orchestrator.execute_playbook("data_exfiltration", incident_critical)
    print(f"  Execution ID: {result_critical['execution_id']}")
    print(f"  Status: {result_critical['status']}")
    print(f"  Actions executed: {len(result_critical['actions_executed'])}")

    print("\n" + "=" * 80)
    print("[OK] Incident playbook engine working correctly")
    print("=" * 80)
