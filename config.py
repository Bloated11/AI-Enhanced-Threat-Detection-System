import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

class AutoBlockConfig:
    CRITICAL_THRESHOLD = float(os.getenv("AUTO_BLOCK_CRITICAL_THRESHOLD", 0.95))
    HIGH_THRESHOLD = float(os.getenv("AUTO_BLOCK_HIGH_THRESHOLD", 0.80))
    MEDIUM_THRESHOLD = float(os.getenv("AUTO_BLOCK_MEDIUM_THRESHOLD", 0.65))
    
    BLOCK_DURATION_CRITICAL = int(os.getenv("BLOCK_DURATION_CRITICAL_HOURS", 72))
    BLOCK_DURATION_HIGH = int(os.getenv("BLOCK_DURATION_HIGH_HOURS", 48))
    BLOCK_DURATION_MEDIUM = int(os.getenv("BLOCK_DURATION_MEDIUM_HOURS", 24))
    
    BEHAVIORAL_WEIGHT = float(os.getenv("AUTO_BLOCK_BEHAVIORAL_WEIGHT", 0.4))
    ANOMALY_WEIGHT = float(os.getenv("AUTO_BLOCK_ANOMALY_WEIGHT", 0.6))

class Config:
    DEBUG = False
    TESTING = False
    
    BASE_DIR = BASE_DIR
    DATABASE_URL = f"sqlite:///{BASE_DIR}/threat_detection.db"
    MODEL_PATH = BASE_DIR / "models" / "threat_detector.pkl"
    LOG_DIR = BASE_DIR / "logs"
    DATA_DIR = BASE_DIR / "data"
    
    FLASK_HOST = "0.0.0.0"
    FLASK_PORT = 5000
    FLASK_DEBUG = False
    
    ANOMALY_THRESHOLD = 0.65
    CRITICAL_THRESHOLD = 0.85
    
    API_KEY_REQUIRED = False
    API_KEY = os.getenv("API_KEY", "dev-key-12345")
    
    BUFFER_SIZE = 1000
    MAX_ALERTS = 10000
    BATCH_SIZE = 32
    
    PACKET_CAPTURE_ENABLED = True
    PACKET_INTERFACE = None
    PACKET_FILTER = "tcp or udp"
    PACKET_COUNT = 0
    
    RETENTION_DAYS = 30
    AUTO_RETRAIN = True
    RETRAIN_INTERVAL = 86400
    
    LOGGING_LEVEL = "INFO"
    LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    
    SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "")
    SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
    SMTP_PORT = int(os.getenv("SMTP_PORT", 587))
    SENDER_EMAIL = os.getenv("SENDER_EMAIL", "")
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
    ALERT_EMAIL_RECIPIENTS = os.getenv("ALERT_EMAIL_RECIPIENTS", "").split(",") if os.getenv("ALERT_EMAIL_RECIPIENTS") else []
    
    AUTO_BLOCK_ENABLED = os.getenv("AUTO_BLOCK_ENABLED", "False").lower() == "true"
    AUTO_BLOCK_THRESHOLD = float(os.getenv("AUTO_BLOCK_THRESHOLD", 0.80))
    IP_WHITELIST = os.getenv("IP_WHITELIST", "").split(",") if os.getenv("IP_WHITELIST") else []
    
    AUTO_BLOCK_CONFIG = AutoBlockConfig()
    
    BEHAVIORAL_PROFILING_ENABLED = True
    CORRELATION_TIME_WINDOW = 300
    
    WEBSOCKET_ENABLED = True
    WEBSOCKET_DEBUG = False
    
    SIEM_INTEGRATION_ENABLED = os.getenv("SIEM_INTEGRATION_ENABLED", "False").lower() == "true"
    SPLUNK_ENABLED = os.getenv("SPLUNK_ENABLED", "False").lower() == "true"
    SPLUNK_HOST = os.getenv("SPLUNK_HOST", "localhost")
    SPLUNK_PORT = int(os.getenv("SPLUNK_PORT", 8088))
    SPLUNK_TOKEN = os.getenv("SPLUNK_TOKEN", "")
    SPLUNK_SSL = os.getenv("SPLUNK_SSL", "True").lower() == "true"
    
    ELK_ENABLED = os.getenv("ELK_ENABLED", "False").lower() == "true"
    ELK_HOST = os.getenv("ELK_HOST", "localhost")
    ELK_PORT = int(os.getenv("ELK_PORT", 9200))
    ELK_USER = os.getenv("ELK_USER", "elastic")
    ELK_PASSWORD = os.getenv("ELK_PASSWORD", "")
    ELK_INDEX_PREFIX = os.getenv("ELK_INDEX_PREFIX", "sec-alerts")
    
    AUTH_ENABLED = os.getenv("AUTH_ENABLED", "False").lower() == "true"
    AUTH_TYPE = os.getenv("AUTH_TYPE", "local")
    JWT_SECRET = os.getenv("JWT_SECRET", "dev-secret-key-change-in-production")
    JWT_EXPIRATION_HOURS = int(os.getenv("JWT_EXPIRATION_HOURS", 24))
    
    LDAP_SERVER = os.getenv("LDAP_SERVER", "")
    LDAP_BASE_DN = os.getenv("LDAP_BASE_DN", "")
    LDAP_BIND_DN = os.getenv("LDAP_BIND_DN", "")
    LDAP_PASSWORD = os.getenv("LDAP_PASSWORD", "")
    
    KAFKA_ENABLED = os.getenv("KAFKA_ENABLED", "False").lower() == "true"
    KAFKA_BROKERS = os.getenv("KAFKA_BROKERS", "localhost:9092").split(",")
    KAFKA_TOPIC_ALERTS = os.getenv("KAFKA_TOPIC_ALERTS", "sec-alerts")
    KAFKA_TOPIC_TRAFFIC = os.getenv("KAFKA_TOPIC_TRAFFIC", "sec-traffic")
    KAFKA_CONSUMER_GROUP = os.getenv("KAFKA_CONSUMER_GROUP", "sec-system")
    KAFKA_BATCH_SIZE = int(os.getenv("KAFKA_BATCH_SIZE", 100))
    KAFKA_FLUSH_INTERVAL_MS = int(os.getenv("KAFKA_FLUSH_INTERVAL_MS", 1000))
    
    KILL_CHAIN_MAPPING_ENABLED = True
    EXPLAINABILITY_ENABLED = True
    HYBRID_DETECTION_ENABLED = True

class DevelopmentConfig(Config):
    DEBUG = True
    FLASK_DEBUG = True
    LOGGING_LEVEL = "DEBUG"

class ProductionConfig(Config):
    DEBUG = False
    API_KEY_REQUIRED = True
    ANOMALY_THRESHOLD = 0.70
    LOGGING_LEVEL = "WARNING"

class TestingConfig(Config):
    TESTING = True
    DATABASE_URL = "sqlite:///:memory:"
    ANOMALY_THRESHOLD = 0.65

config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}

def get_config():
    env = os.getenv('FLASK_ENV', 'development')
    return config.get(env, config['default'])
