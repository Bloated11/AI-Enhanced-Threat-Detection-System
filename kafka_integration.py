import logging
import json
import threading
from datetime import datetime
from typing import Dict, List, Callable, Optional
from queue import Queue, Empty
from collections import defaultdict

logger = logging.getLogger(__name__)


class KafkaProducer:
    """High-performance Kafka producer for alerts and traffic"""

    def __init__(self, brokers: List[str], topic: str, batch_size: int = 100, 
                 flush_interval_ms: int = 1000):
        self.brokers = brokers
        self.topic = topic
        self.batch_size = batch_size
        self.flush_interval_ms = flush_interval_ms
        self.batch_buffer = []
        self.lock = threading.Lock()
        self.stats = {
            "messages_sent": 0,
            "batches_sent": 0,
            "bytes_sent": 0,
            "errors": 0
        }

    def send(self, message: Dict, key: Optional[str] = None) -> bool:
        """Send message to Kafka topic"""
        try:
            # In production, use: from kafka import KafkaProducer
            # This is a mock implementation for demonstration
            
            with self.lock:
                self.batch_buffer.append({
                    "key": key,
                    "value": message,
                    "timestamp": datetime.now().isoformat()
                })
                
                self.stats["messages_sent"] += 1
                self.stats["bytes_sent"] += len(json.dumps(message))

                if len(self.batch_buffer) >= self.batch_size:
                    return self.flush()

            return True

        except Exception as e:
            logger.error(f"Error sending message to Kafka: {e}")
            self.stats["errors"] += 1
            return False

    def flush(self) -> bool:
        """Flush buffered messages to Kafka"""
        try:
            if not self.batch_buffer:
                return True

            with self.lock:
                messages_to_send = self.batch_buffer.copy()
                self.batch_buffer.clear()

            # In production: self.producer.send_messages(messages_to_send)
            # Mock implementation logs the batch
            logger.debug(f"Flushing {len(messages_to_send)} messages to {self.topic}")
            self.stats["batches_sent"] += 1

            return True

        except Exception as e:
            logger.error(f"Error flushing Kafka messages: {e}")
            self.stats["errors"] += 1
            return False

    def get_stats(self) -> Dict:
        """Get producer statistics"""
        with self.lock:
            return self.stats.copy()


class KafkaConsumer:
    """Kafka consumer for processing alerts and traffic"""

    def __init__(self, brokers: List[str], topics: List[str], group_id: str,
                 callback: Optional[Callable] = None):
        self.brokers = brokers
        self.topics = topics
        self.group_id = group_id
        self.callback = callback
        self.running = False
        self.consumer_thread = None
        self.message_queue = Queue(maxsize=10000)
        self.stats = {
            "messages_received": 0,
            "messages_processed": 0,
            "errors": 0,
            "processing_time_ms": 0
        }

    def start(self):
        """Start consuming messages"""
        if self.running:
            logger.warning("Consumer already running")
            return

        self.running = True
        self.consumer_thread = threading.Thread(target=self._consume_loop, daemon=True)
        self.consumer_thread.start()
        logger.info(f"Kafka consumer started for topics: {self.topics}")

    def stop(self):
        """Stop consuming messages"""
        self.running = False
        if self.consumer_thread:
            self.consumer_thread.join(timeout=5)
        logger.info("Kafka consumer stopped")

    def _consume_loop(self):
        """Main consumer loop (mock implementation)"""
        while self.running:
            try:
                # In production: use KafkaConsumer from kafka-python
                # messages = self.consumer.poll(timeout_ms=1000)
                
                # Mock: simulate consuming messages
                import time
                time.sleep(0.1)
                
                logger.debug(f"Consumer listening on {self.topics}")
            except Exception as e:
                logger.error(f"Error in consumer loop: {e}")
                self.stats["errors"] += 1

    def add_message(self, message: Dict):
        """Add message to processing queue (for testing)"""
        try:
            self.message_queue.put(message, block=False)
            self.stats["messages_received"] += 1
            
            if self.callback:
                self.callback(message)
                self.stats["messages_processed"] += 1
        except Exception as e:
            logger.error(f"Error processing message: {e}")
            self.stats["errors"] += 1

    def get_stats(self) -> Dict:
        """Get consumer statistics"""
        return self.stats.copy()


class KafkaStreamProcessor:
    """Processes streaming data from Kafka"""

    def __init__(self, brokers: List[str]):
        self.brokers = brokers
        self.alert_producer = KafkaProducer(brokers, "sec-alerts", batch_size=100)
        self.traffic_producer = KafkaProducer(brokers, "sec-traffic", batch_size=100)
        self.processing_stats = defaultdict(int)
        self.last_offset = {}

    def process_traffic_stream(self, traffic_records: List[Dict]) -> Dict:
        """
        Process traffic stream at high throughput
        Optimized for 100K+ flows/sec
        """
        stats = {
            "processed": 0,
            "sent_to_kafka": 0,
            "errors": 0,
            "start_time": datetime.now()
        }

        for traffic in traffic_records:
            try:
                enriched_traffic = self._enrich_traffic(traffic)
                
                key = f"{traffic.get('src_ip')}:{traffic.get('dst_ip')}"
                
                if self.traffic_producer.send(enriched_traffic, key=key):
                    stats["sent_to_kafka"] += 1
                
                stats["processed"] += 1
                self.processing_stats["traffic_processed"] += 1

            except Exception as e:
                logger.error(f"Error processing traffic: {e}")
                stats["errors"] += 1

        stats["duration_seconds"] = (datetime.now() - stats["start_time"]).total_seconds()
        stats["throughput_events_per_sec"] = stats["processed"] / stats["duration_seconds"] if stats["duration_seconds"] > 0 else 0

        return stats

    def process_alert_stream(self, alerts: List[Dict]) -> Dict:
        """Process alert stream"""
        stats = {
            "processed": 0,
            "sent_to_kafka": 0,
            "errors": 0,
            "start_time": datetime.now()
        }

        for alert in alerts:
            try:
                enriched_alert = self._enrich_alert(alert)
                
                key = f"{alert.get('id')}"
                
                if self.alert_producer.send(enriched_alert, key=key):
                    stats["sent_to_kafka"] += 1
                
                stats["processed"] += 1
                self.processing_stats["alerts_processed"] += 1

            except Exception as e:
                logger.error(f"Error processing alert: {e}")
                stats["errors"] += 1

        stats["duration_seconds"] = (datetime.now() - stats["start_time"]).total_seconds()
        return stats

    def _enrich_traffic(self, traffic: Dict) -> Dict:
        """Add metadata to traffic record"""
        return {
            **traffic,
            "processed_at": datetime.now().isoformat(),
            "source_system": "sec-threat-detector",
            "kafka_topic": "sec-traffic"
        }

    def _enrich_alert(self, alert: Dict) -> Dict:
        """Add metadata to alert"""
        return {
            **alert,
            "processed_at": datetime.now().isoformat(),
            "source_system": "sec-threat-detector",
            "kafka_topic": "sec-alerts"
        }

    def get_stats(self) -> Dict:
        """Get overall processing statistics"""
        return {
            "traffic_producer": self.traffic_producer.get_stats(),
            "alert_producer": self.alert_producer.get_stats(),
            "processing_stats": dict(self.processing_stats)
        }

    def flush_all(self) -> Dict:
        """Flush all producers"""
        traffic_flushed = self.traffic_producer.flush()
        alerts_flushed = self.alert_producer.flush()

        return {
            "traffic_flushed": traffic_flushed,
            "alerts_flushed": alerts_flushed
        }


class KafkaConnector:
    """Main Kafka integration coordinator"""

    def __init__(self, config):
        self.config = config
        self.enabled = config.KAFKA_ENABLED
        self.brokers = config.KAFKA_BROKERS
        self.processor = KafkaStreamProcessor(self.brokers) if self.enabled else None
        self.alert_consumer = None
        self.traffic_consumer = None

    def start(self):
        """Start Kafka consumers"""
        if not self.enabled:
            logger.info("Kafka integration disabled")
            return

        try:
            self.alert_consumer = KafkaConsumer(
                self.brokers,
                [self.config.KAFKA_TOPIC_ALERTS],
                self.config.KAFKA_CONSUMER_GROUP
            )
            self.alert_consumer.start()

            self.traffic_consumer = KafkaConsumer(
                self.brokers,
                [self.config.KAFKA_TOPIC_TRAFFIC],
                self.config.KAFKA_CONSUMER_GROUP
            )
            self.traffic_consumer.start()

            logger.info("Kafka consumers started")

        except Exception as e:
            logger.error(f"Error starting Kafka consumers: {e}")

    def stop(self):
        """Stop Kafka consumers"""
        if self.alert_consumer:
            self.alert_consumer.stop()
        if self.traffic_consumer:
            self.traffic_consumer.stop()

    def send_alert(self, alert: Dict) -> bool:
        """Send alert to Kafka"""
        if not self.enabled or not self.processor:
            return False

        try:
            key = f"{alert.get('id')}"
            return self.processor.alert_producer.send(alert, key=key)
        except Exception as e:
            logger.error(f"Error sending alert to Kafka: {e}")
            return False

    def send_traffic(self, traffic: Dict) -> bool:
        """Send traffic to Kafka"""
        if not self.enabled or not self.processor:
            return False

        try:
            key = f"{traffic.get('src_ip')}:{traffic.get('dst_ip')}"
            return self.processor.traffic_producer.send(traffic, key=key)
        except Exception as e:
            logger.error(f"Error sending traffic to Kafka: {e}")
            return False

    def process_batch(self, alerts: List[Dict], traffic_records: List[Dict]) -> Dict:
        """Process batch of alerts and traffic"""
        if not self.enabled or not self.processor:
            return {"error": "Kafka not enabled"}

        results = {
            "alerts": self.processor.process_alert_stream(alerts),
            "traffic": self.processor.process_traffic_stream(traffic_records)
        }

        return results

    def get_status(self) -> Dict:
        """Get Kafka integration status"""
        status = {
            "enabled": self.enabled,
            "brokers": self.brokers,
            "topics": {
                "alerts": self.config.KAFKA_TOPIC_ALERTS,
                "traffic": self.config.KAFKA_TOPIC_TRAFFIC
            }
        }

        if self.processor:
            status["stats"] = self.processor.get_stats()

        if self.alert_consumer:
            status["alert_consumer"] = self.alert_consumer.get_stats()

        if self.traffic_consumer:
            status["traffic_consumer"] = self.traffic_consumer.get_stats()

        return status

    def flush(self) -> Dict:
        """Flush all pending messages"""
        if not self.enabled or not self.processor:
            return {"error": "Kafka not enabled"}

        return self.processor.flush_all()


class HighThroughputOptimizer:
    """Optimizations for handling 100K+ events/sec"""

    @staticmethod
    def batch_records(records: List[Dict], batch_size: int = 1000) -> List[List[Dict]]:
        """Batch records for efficient processing"""
        batches = []
        for i in range(0, len(records), batch_size):
            batches.append(records[i:i+batch_size])
        return batches

    @staticmethod
    def partition_by_key(records: List[Dict], key_field: str) -> Dict[str, List[Dict]]:
        """Partition records by key for Kafka partitioning"""
        partitions = defaultdict(list)
        for record in records:
            key = record.get(key_field, "default")
            partitions[key].append(record)
        return dict(partitions)

    @staticmethod
    def estimate_throughput(record_count: int, processing_time_seconds: float) -> float:
        """Estimate throughput (events/sec)"""
        if processing_time_seconds <= 0:
            return 0.0
        return record_count / processing_time_seconds

    @staticmethod
    def create_partition_strategy(ip_based: bool = True) -> Callable:
        """Create partitioning strategy function"""
        if ip_based:
            return lambda record: f"{record.get('src_ip', 'unknown')}:{record.get('dst_ip', 'unknown')}"
        else:
            return lambda record: f"{record.get('id', 'unknown')}"

    @staticmethod
    def optimize_batch_size(estimated_throughput: float, target_latency_ms: int = 1000) -> int:
        """Calculate optimal batch size for target latency"""
        # Batch size = throughput (events/sec) * target_latency (sec)
        optimal_size = max(10, int((estimated_throughput / 1000) * target_latency_ms))
        return min(optimal_size, 10000)
