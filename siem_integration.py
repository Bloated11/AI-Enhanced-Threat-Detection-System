import logging
import json
from datetime import datetime
from typing import Dict, List, Optional
from urllib.parse import urljoin

logger = logging.getLogger(__name__)


class SIEMConnector:
    """Base class for SIEM connectors"""

    def __init__(self):
        self.name = "BaseSIEM"
        self.enabled = False
        self.last_sync = None
        self.sent_events = 0
        self.failed_events = 0

    def send_event(self, event: Dict) -> bool:
        """Send event to SIEM"""
        raise NotImplementedError

    def send_batch(self, events: List[Dict]) -> Dict:
        """Send batch of events"""
        results = {"success": 0, "failed": 0}
        for event in events:
            try:
                if self.send_event(event):
                    results["success"] += 1
                    self.sent_events += 1
                else:
                    results["failed"] += 1
                    self.failed_events += 1
            except Exception as e:
                logger.error(f"Error sending event to {self.name}: {e}")
                results["failed"] += 1
                self.failed_events += 1

        self.last_sync = datetime.now()
        return results

    def get_status(self) -> Dict:
        """Get connector status"""
        return {
            "name": self.name,
            "enabled": self.enabled,
            "last_sync": self.last_sync.isoformat() if self.last_sync else None,
            "sent_events": self.sent_events,
            "failed_events": self.failed_events
        }


class SplunkConnector(SIEMConnector):
    """Splunk HTTP Event Collector (HEC) integration"""

    def __init__(self, host: str = "localhost", port: int = 8088, token: str = "", ssl: bool = True):
        super().__init__()
        self.name = "Splunk"
        self.host = host
        self.port = port
        self.token = token
        self.ssl = ssl
        self.enabled = bool(token)
        self.protocol = "https" if ssl else "http"
        self.hec_url = f"{self.protocol}://{self.host}:{self.port}/services/collector"

    def send_event(self, event: Dict) -> bool:
        """Send event to Splunk HEC"""
        if not self.enabled or not self.token:
            logger.warning("Splunk connector not enabled or no token provided")
            return False

        try:
            import requests

            headers = {
                "Authorization": f"Splunk {self.token}",
                "Content-Type": "application/json"
            }

            payload = {
                "source": event.get("source", "sec-system"),
                "sourcetype": event.get("sourcetype", "sec:alert"),
                "event": event
            }

            response = requests.post(
                self.hec_url,
                json=payload,
                headers=headers,
                verify=False,
                timeout=5
            )

            if response.status_code == 200:
                logger.debug(f"Event sent to Splunk: {event.get('id', 'unknown')}")
                return True
            else:
                logger.warning(f"Splunk HEC returned {response.status_code}: {response.text}")
                return False

        except Exception as e:
            logger.error(f"Error sending event to Splunk: {e}")
            return False

    def get_status(self) -> Dict:
        """Get Splunk connector status with additional details"""
        status = super().get_status()
        status.update({
            "host": self.host,
            "port": self.port,
            "url": self.hec_url,
            "ssl": self.ssl
        })
        return status


class ELKConnector(SIEMConnector):
    """Elasticsearch/ELK Stack integration"""

    def __init__(self, host: str = "localhost", port: int = 9200, user: str = "elastic",
                 password: str = "", index_prefix: str = "sec-alerts"):
        super().__init__()
        self.name = "ELK"
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.index_prefix = index_prefix
        self.enabled = bool(host)
        self.base_url = f"http://{host}:{port}"
        self.current_index = self._get_index_name()

    def _get_index_name(self) -> str:
        """Get current index name based on date"""
        today = datetime.now().strftime("%Y.%m.%d")
        return f"{self.index_prefix}-{today}"

    def _get_auth(self) -> tuple:
        """Get authentication tuple for requests"""
        return (self.user, self.password) if self.password else None

    def send_event(self, event: Dict) -> bool:
        """Send event to Elasticsearch"""
        if not self.enabled:
            logger.warning("ELK connector not enabled")
            return False

        try:
            import requests

            event_with_timestamp = {
                **event,
                "@timestamp": datetime.now().isoformat(),
                "source_system": "sec-threat-detector"
            }

            url = f"{self.base_url}/{self.current_index}/_doc"

            response = requests.post(
                url,
                json=event_with_timestamp,
                auth=self._get_auth(),
                timeout=5
            )

            if response.status_code in [200, 201]:
                logger.debug(f"Event sent to ELK: {event.get('id', 'unknown')}")
                return True
            else:
                logger.warning(f"ELK returned {response.status_code}: {response.text}")
                return False

        except Exception as e:
            logger.error(f"Error sending event to ELK: {e}")
            return False

    def search(self, query: Dict, size: int = 100) -> Optional[Dict]:
        """Search Elasticsearch for events"""
        if not self.enabled:
            return None

        try:
            import requests

            url = f"{self.base_url}/{self.index_prefix}-*/_search"

            response = requests.get(
                url,
                json={"query": query, "size": size},
                auth=self._get_auth(),
                timeout=10
            )

            if response.status_code == 200:
                return response.json()
            else:
                logger.warning(f"ELK search failed: {response.status_code}")
                return None

        except Exception as e:
            logger.error(f"Error searching ELK: {e}")
            return None

    def get_status(self) -> Dict:
        """Get ELK connector status with additional details"""
        status = super().get_status()
        status.update({
            "host": self.host,
            "port": self.port,
            "index_prefix": self.index_prefix,
            "current_index": self.current_index
        })

        if self.enabled:
            try:
                import requests
                response = requests.get(
                    f"{self.base_url}/_cluster/health",
                    auth=self._get_auth(),
                    timeout=5
                )
                if response.status_code == 200:
                    health = response.json()
                    status["elasticsearch_status"] = health.get("status", "unknown")
                    status["elasticsearch_nodes"] = health.get("number_of_nodes", 0)
            except Exception as e:
                logger.debug(f"Could not get ELK health: {e}")
                status["elasticsearch_status"] = "unknown"

        return status


class SIEMIntegrationManager:
    """Manages multiple SIEM connectors"""

    def __init__(self, config=None):
        self.config = config
        self.connectors = {}
        self.event_queue = []
        self.queue_size = 1000
        self._initialize_connectors()

    def _initialize_connectors(self):
        """Initialize SIEM connectors from config"""
        if not self.config:
            logger.warning("No config provided to SIEM manager")
            return

        if self.config.SPLUNK_ENABLED and self.config.SPLUNK_TOKEN:
            splunk = SplunkConnector(
                host=self.config.SPLUNK_HOST,
                port=self.config.SPLUNK_PORT,
                token=self.config.SPLUNK_TOKEN,
                ssl=self.config.SPLUNK_SSL
            )
            self.connectors["splunk"] = splunk
            logger.info("Splunk connector initialized")

        if self.config.ELK_ENABLED:
            elk = ELKConnector(
                host=self.config.ELK_HOST,
                port=self.config.ELK_PORT,
                user=self.config.ELK_USER,
                password=self.config.ELK_PASSWORD,
                index_prefix=self.config.ELK_INDEX_PREFIX
            )
            self.connectors["elk"] = elk
            logger.info("ELK connector initialized")

    def send_alert(self, alert: Dict, async_mode: bool = True) -> Dict:
        """Send alert to all configured SIEM systems"""
        alert_with_metadata = {
            **alert,
            "sent_at": datetime.now().isoformat(),
            "siem_sources": []
        }

        if async_mode:
            self.event_queue.append(alert_with_metadata)
            if len(self.event_queue) >= self.queue_size:
                return self.flush_queue()
            return {"queued": True, "queue_size": len(self.event_queue)}

        results = {}
        for siem_name, connector in self.connectors.items():
            try:
                if connector.send_event(alert_with_metadata):
                    alert_with_metadata["siem_sources"].append(siem_name)
                    results[siem_name] = {"sent": True}
                else:
                    results[siem_name] = {"sent": False, "error": "Send failed"}
            except Exception as e:
                results[siem_name] = {"sent": False, "error": str(e)}
                logger.error(f"Error sending to {siem_name}: {e}")

        return results

    def send_batch(self, alerts: List[Dict]) -> Dict:
        """Send batch of alerts to all SIEM systems"""
        results = {siem_name: {"success": 0, "failed": 0} for siem_name in self.connectors}

        for alert in alerts:
            for siem_name, connector in self.connectors.items():
                try:
                    if connector.send_event(alert):
                        results[siem_name]["success"] += 1
                    else:
                        results[siem_name]["failed"] += 1
                except Exception as e:
                    results[siem_name]["failed"] += 1
                    logger.error(f"Error sending batch to {siem_name}: {e}")

        return results

    def flush_queue(self) -> Dict:
        """Send all queued events to SIEM systems"""
        if not self.event_queue:
            return {"queued": 0, "sent": 0}

        alerts_to_send = self.event_queue.copy()
        self.event_queue.clear()

        results = self.send_batch(alerts_to_send)
        results["queued"] = 0
        results["total_sent"] = len(alerts_to_send)

        logger.info(f"Flushed {len(alerts_to_send)} events to SIEM systems")
        return results

    def get_connector_statuses(self) -> Dict:
        """Get status of all SIEM connectors"""
        return {
            siem_name: connector.get_status()
            for siem_name, connector in self.connectors.items()
        }

    def add_connector(self, name: str, connector: SIEMConnector):
        """Add custom SIEM connector"""
        self.connectors[name] = connector
        logger.info(f"Added SIEM connector: {name}")

    def get_queue_status(self) -> Dict:
        """Get event queue status"""
        return {
            "queue_size": len(self.event_queue),
            "queue_capacity": self.queue_size,
            "queue_utilization": len(self.event_queue) / self.queue_size
        }

    def format_alert_for_siem(self, alert: Dict, include_context: bool = True) -> Dict:
        """Format alert for SIEM ingestion"""
        formatted = {
            "alert_id": alert.get("id"),
            "timestamp": alert.get("timestamp", datetime.now().isoformat()),
            "severity": alert.get("severity", "UNKNOWN"),
            "alert_type": alert.get("alert_type", "Unknown"),
            "source_ip": alert.get("src_ip", ""),
            "destination_ip": alert.get("dst_ip", ""),
            "source_port": alert.get("src_port", ""),
            "destination_port": alert.get("dst_port", ""),
            "protocol": alert.get("protocol", ""),
            "anomaly_score": alert.get("anomaly_score", 0),
            "is_anomalous": alert.get("is_anomalous", True),
            "detection_source": "sec-threat-detector"
        }

        if include_context:
            formatted.update({
                "kill_chain_stage": alert.get("kill_chain_stage"),
                "behavioral_profile": alert.get("behavioral_profile"),
                "incident_id": alert.get("incident_id"),
                "blocked": alert.get("blocked", False),
                "auto_response_action": alert.get("auto_response_action")
            })

        return formatted

    def search_siem(self, query: Dict, siem_name: str = "elk") -> Optional[Dict]:
        """Search SIEM for events"""
        if siem_name not in self.connectors:
            logger.warning(f"SIEM connector '{siem_name}' not found")
            return None

        connector = self.connectors[siem_name]
        if not hasattr(connector, 'search'):
            logger.warning(f"SIEM connector '{siem_name}' does not support search")
            return None

        return connector.search(query)

    def get_alert_statistics(self) -> Dict:
        """Get statistics from all SIEM systems"""
        stats = {
            "timestamp": datetime.now().isoformat(),
            "connectors": {}
        }

        for siem_name, connector in self.connectors.items():
            stats["connectors"][siem_name] = {
                "enabled": connector.enabled,
                "sent_events": connector.sent_events,
                "failed_events": connector.failed_events,
                "last_sync": connector.last_sync.isoformat() if connector.last_sync else None
            }

        stats["total_sent"] = sum(c.sent_events for c in self.connectors.values())
        stats["total_failed"] = sum(c.failed_events for c in self.connectors.values())

        return stats


class SIEMEventFormatter:
    """Standardized event formatting for different SIEM systems"""

    @staticmethod
    def format_for_splunk(event: Dict) -> Dict:
        """Format event for Splunk"""
        return {
            "source": event.get("source", "sec-system"),
            "sourcetype": event.get("sourcetype", "sec:alert"),
            "host": event.get("hostname", "unknown"),
            "event": event,
            "_raw": json.dumps(event)
        }

    @staticmethod
    def format_for_elk(event: Dict) -> Dict:
        """Format event for ELK"""
        return {
            **event,
            "@timestamp": datetime.now().isoformat(),
            "tags": ["security", "anomaly"],
            "index_meta": {
                "source_system": "sec-threat-detector",
                "ingest_pipeline": "sec-alert-normalization"
            }
        }

    @staticmethod
    def normalize_severity(splunk_severity: str) -> str:
        """Normalize severity levels across SIEM systems"""
        severity_map = {
            "critical": "CRITICAL",
            "high": "HIGH",
            "medium": "MEDIUM",
            "low": "LOW",
            "info": "INFO"
        }
        return severity_map.get(splunk_severity.lower(), "UNKNOWN")
