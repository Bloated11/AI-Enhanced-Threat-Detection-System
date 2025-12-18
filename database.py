from sqlalchemy import create_engine, Column, String, Float, DateTime, Integer, Boolean, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from datetime import datetime, timedelta
from config import get_config
import logging

logger = logging.getLogger(__name__)

Base = declarative_base()
config = get_config()

class AlertRecord(Base):
    __tablename__ = 'alerts'
    
    id = Column(String(50), primary_key=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    alert_type = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    src_ip = Column(String(15), nullable=False, index=True)
    dst_ip = Column(String(15), nullable=False, index=True)
    src_port = Column(Integer)
    dst_port = Column(Integer)
    protocol = Column(String(10))
    anomaly_score = Column(Float)
    description = Column(Text)
    acknowledged = Column(Boolean, default=False)
    notes = Column(Text)
    investigation_status = Column(String(50), default='NEW')
    
    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'alert_type': self.alert_type,
            'severity': self.severity,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'anomaly_score': round(self.anomaly_score, 3) if self.anomaly_score is not None else None,
            'description': self.description,
            'acknowledged': self.acknowledged,
            'notes': self.notes,
            'investigation_status': self.investigation_status
        }

class TrafficRecord(Base):
    __tablename__ = 'traffic'
    
    id = Column(String(50), primary_key=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    src_ip = Column(String(15), nullable=False, index=True)
    dst_ip = Column(String(15), nullable=False, index=True)
    src_port = Column(Integer)
    dst_port = Column(Integer)
    protocol = Column(String(10))
    packet_size = Column(Float)
    duration = Column(Float)
    flow_rate = Column(Float)
    entropy = Column(Float)
    byte_count = Column(Float)
    is_anomaly = Column(Boolean, default=False)
    anomaly_score = Column(Float)

class Statistics(Base):
    __tablename__ = 'statistics'
    
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    total_flows = Column(Integer)
    anomalies_detected = Column(Integer)
    normal_flows = Column(Integer)
    threat_level = Column(String(20))
    avg_anomaly_score = Column(Float)
    model_accuracy = Column(Float)

class DatabaseManager:
    def __init__(self, config_obj=None):
        self.config = config_obj or config
        self.engine = create_engine(
            self.config.DATABASE_URL,
            echo=False,
            pool_pre_ping=True
        )
        self.SessionLocal = sessionmaker(bind=self.engine)
        self.init_db()
    
    def init_db(self):
        try:
            Base.metadata.create_all(self.engine)
            logger.info("Database initialized successfully")
        except Exception as e:
            logger.error(f"Database initialization failed: {e}")
            raise
    
    def get_session(self) -> Session:
        return self.SessionLocal()
    
    def add_alert(self, alert_dict) -> bool:
        try:
            session = self.get_session()
            alert = AlertRecord(
                id=alert_dict.get('id'),
                timestamp=alert_dict.get('timestamp', datetime.now()),
                alert_type=alert_dict.get('alert_type'),
                severity=alert_dict.get('severity'),
                src_ip=alert_dict.get('src_ip'),
                dst_ip=alert_dict.get('dst_ip'),
                src_port=alert_dict.get('src_port'),
                dst_port=alert_dict.get('dst_port'),
                protocol=alert_dict.get('protocol'),
                anomaly_score=alert_dict.get('anomaly_score', 0),
                description=alert_dict.get('description')
            )
            session.add(alert)
            session.commit()
            session.close()
            return True
        except Exception as e:
            logger.error(f"Failed to add alert: {e}")
            return False
    
    def add_traffic_record(self, traffic_dict) -> bool:
        try:
            session = self.get_session()
            record = TrafficRecord(
                id=traffic_dict.get('id'),
                timestamp=traffic_dict.get('timestamp', datetime.now()),
                src_ip=traffic_dict.get('src_ip'),
                dst_ip=traffic_dict.get('dst_ip'),
                src_port=traffic_dict.get('src_port'),
                dst_port=traffic_dict.get('dst_port'),
                protocol=traffic_dict.get('protocol'),
                packet_size=traffic_dict.get('packet_size'),
                duration=traffic_dict.get('duration'),
                flow_rate=traffic_dict.get('flow_rate'),
                entropy=traffic_dict.get('entropy'),
                byte_count=traffic_dict.get('byte_count'),
                is_anomaly=traffic_dict.get('is_anomaly', False),
                anomaly_score=traffic_dict.get('anomaly_score', 0)
            )
            session.add(record)
            session.commit()
            session.close()
            return True
        except Exception as e:
            logger.error(f"Failed to add traffic record: {e}")
            return False
    
    def get_recent_alerts(self, limit=100, days=1):
        try:
            session = self.get_session()
            cutoff_date = datetime.now() - timedelta(days=days)
            alerts = session.query(AlertRecord).filter(
                AlertRecord.timestamp >= cutoff_date
            ).order_by(AlertRecord.timestamp.desc()).limit(limit).all()
            
            result = [alert.to_dict() for alert in alerts]
            session.close()
            return result
        except Exception as e:
            logger.error(f"Failed to retrieve alerts: {e}")
            return []
    
    def get_alerts(self, limit=100):
        try:
            session = self.get_session()
            alerts = session.query(AlertRecord).order_by(
                AlertRecord.timestamp.desc()
            ).limit(limit).all()
            
            result = [alert.to_dict() for alert in alerts]
            session.close()
            return result
        except Exception as e:
            logger.error(f"Failed to retrieve alerts: {e}")
            return []
    
    def get_alerts_by_severity(self, severity, limit=100):
        try:
            session = self.get_session()
            alerts = session.query(AlertRecord).filter(
                AlertRecord.severity == severity
            ).order_by(AlertRecord.timestamp.desc()).limit(limit).all()
            
            result = [alert.to_dict() for alert in alerts]
            session.close()
            return result
        except Exception as e:
            logger.error(f"Failed to retrieve alerts: {e}")
            return []
    
    def get_alerts_by_ip(self, ip_address, limit=100):
        try:
            session = self.get_session()
            alerts = session.query(AlertRecord).filter(
                (AlertRecord.src_ip == ip_address) | (AlertRecord.dst_ip == ip_address)
            ).order_by(AlertRecord.timestamp.desc()).limit(limit).all()
            
            result = [alert.to_dict() for alert in alerts]
            session.close()
            return result
        except Exception as e:
            logger.error(f"Failed to retrieve alerts: {e}")
            return []
    
    def acknowledge_alert(self, alert_id, note=''):
        try:
            session = self.get_session()
            alert = session.query(AlertRecord).filter(AlertRecord.id == alert_id).first()
            if alert:
                alert.acknowledged = True
                alert.investigation_status = 'ACKNOWLEDGED'
                if note:
                    alert.notes = note
                session.commit()
                session.close()
                return True
            session.close()
            return False
        except Exception as e:
            logger.error(f"Failed to acknowledge alert: {e}")
            return False
    
    def get_alert(self, alert_id):
        try:
            session = self.get_session()
            alert = session.query(AlertRecord).filter(AlertRecord.id == alert_id).first()
            
            result = alert.to_dict() if alert else None
            session.close()
            return result
        except Exception as e:
            logger.error(f"Failed to retrieve alert: {e}")
            return None
    
    def cleanup_old_alerts(self, retention_days=30):
        return self.cleanup_old_data(retention_days=retention_days)
    
    def get_statistics(self, days=1):
        try:
            session = self.get_session()
            cutoff_date = datetime.now() - timedelta(days=days)
            
            total_alerts = session.query(AlertRecord).filter(
                AlertRecord.timestamp >= cutoff_date
            ).count()
            
            critical = session.query(AlertRecord).filter(
                AlertRecord.severity == 'CRITICAL',
                AlertRecord.timestamp >= cutoff_date
            ).count()
            
            high = session.query(AlertRecord).filter(
                AlertRecord.severity == 'HIGH',
                AlertRecord.timestamp >= cutoff_date
            ).count()
            
            acknowledged = session.query(AlertRecord).filter(
                AlertRecord.acknowledged == True,
                AlertRecord.timestamp >= cutoff_date
            ).count()
            
            session.close()
            
            return {
                'total_alerts': total_alerts,
                'critical': critical,
                'high': high,
                'acknowledged': acknowledged,
                'unacknowledged': total_alerts - acknowledged
            }
        except Exception as e:
            logger.error(f"Failed to get statistics: {e}")
            return {}
    
    def cleanup_old_data(self, retention_days=30):
        try:
            session = self.get_session()
            cutoff_date = datetime.now() - timedelta(days=retention_days)
            
            deleted_alerts = session.query(AlertRecord).filter(
                AlertRecord.timestamp < cutoff_date
            ).delete()
            
            deleted_traffic = session.query(TrafficRecord).filter(
                TrafficRecord.timestamp < cutoff_date
            ).delete()
            
            session.commit()
            session.close()
            
            logger.info(f"Cleanup: Deleted {deleted_alerts} alerts and {deleted_traffic} traffic records")
            return deleted_alerts + deleted_traffic
        except Exception as e:
            logger.error(f"Failed to cleanup old data: {e}")
            return 0
    
    def close(self):
        self.engine.dispose()
