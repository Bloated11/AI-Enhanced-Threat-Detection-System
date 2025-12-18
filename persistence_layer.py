import hashlib
import json
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from sqlalchemy import create_engine, Column, String, Integer, Float, DateTime, Text, Boolean, Index
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from enum import Enum

Base = declarative_base()

class AlertModel(Base):
    __tablename__ = 'alerts'
    
    id = Column(String(50), primary_key=True)
    alert_id = Column(String(50), unique=True, index=True)
    title = Column(String(255), index=True)
    severity = Column(String(20), index=True)
    event_type = Column(String(100), index=True)
    source_ip = Column(String(50), index=True)
    destination_ip = Column(String(50), index=True)
    timestamp = Column(DateTime, index=True)
    description = Column(Text)
    status = Column(String(20), default='open', index=True)
    confidence = Column(Float)
    raw_data = Column(Text)
    created_at = Column(DateTime, default=datetime.now, index=True)
    
    __table_args__ = (
        Index('idx_severity_timestamp', 'severity', 'timestamp'),
        Index('idx_source_timestamp', 'source_ip', 'timestamp'),
        Index('idx_event_type_timestamp', 'event_type', 'timestamp'),
    )

class CaseModel(Base):
    __tablename__ = 'cases'
    
    id = Column(String(50), primary_key=True)
    case_id = Column(String(50), unique=True, index=True)
    title = Column(String(255), index=True)
    case_type = Column(String(50), index=True)
    severity = Column(String(20), index=True)
    status = Column(String(20), default='open', index=True)
    assigned_to = Column(String(100), index=True)
    description = Column(Text)
    evidence_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.now, index=True)
    updated_at = Column(DateTime, default=datetime.now)
    closed_at = Column(DateTime, nullable=True)
    
    __table_args__ = (
        Index('idx_case_status_created', 'status', 'created_at'),
        Index('idx_case_assigned_status', 'assigned_to', 'status'),
    )

class ThreatIntelModel(Base):
    __tablename__ = 'threat_intel'
    
    id = Column(String(50), primary_key=True)
    indicator_type = Column(String(50), index=True)
    indicator_value = Column(String(255), unique=True, index=True)
    threat_level = Column(String(20), index=True)
    confidence = Column(Float)
    source = Column(String(100), index=True)
    last_seen = Column(DateTime, index=True)
    description = Column(Text)
    created_at = Column(DateTime, default=datetime.now)
    
    __table_args__ = (
        Index('idx_indicator_type_value', 'indicator_type', 'indicator_value'),
        Index('idx_threat_level_source', 'threat_level', 'source'),
    )

class UserActivityModel(Base):
    __tablename__ = 'user_activities'
    
    id = Column(String(50), primary_key=True)
    user_id = Column(String(100), index=True)
    username = Column(String(100), index=True)
    activity_type = Column(String(50), index=True)
    resource = Column(String(255), index=True)
    action = Column(String(50))
    timestamp = Column(DateTime, index=True)
    source_ip = Column(String(50), index=True)
    risk_score = Column(Float, default=0)
    created_at = Column(DateTime, default=datetime.now)
    
    __table_args__ = (
        Index('idx_user_timestamp', 'user_id', 'timestamp'),
        Index('idx_activity_type_timestamp', 'activity_type', 'timestamp'),
    )

class IncidentModel(Base):
    __tablename__ = 'incidents'
    
    id = Column(String(50), primary_key=True)
    incident_id = Column(String(50), unique=True, index=True)
    title = Column(String(255), index=True)
    description = Column(Text)
    severity = Column(String(20), index=True)
    status = Column(String(20), default='open', index=True)
    alert_count = Column(Integer, default=0)
    affected_systems = Column(Integer, default=0)
    detected_at = Column(DateTime, index=True)
    resolved_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.now, index=True)
    
    __table_args__ = (
        Index('idx_incident_severity_created', 'severity', 'created_at'),
        Index('idx_incident_status_detected', 'status', 'detected_at'),
    )

class RuleModel(Base):
    __tablename__ = 'rules'
    
    id = Column(String(50), primary_key=True)
    rule_id = Column(String(50), unique=True, index=True)
    name = Column(String(255), index=True)
    rule_type = Column(String(50), index=True)
    severity = Column(String(20))
    status = Column(String(20), default='active', index=True)
    match_count = Column(Integer, default=0)
    false_positive_count = Column(Integer, default=0)
    precision = Column(Float, default=0)
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now)
    
    __table_args__ = (
        Index('idx_rule_status_type', 'status', 'rule_type'),
    )

class DeceptionEventModel(Base):
    __tablename__ = 'deception_events'
    
    id = Column(String(50), primary_key=True)
    event_id = Column(String(50), unique=True, index=True)
    event_type = Column(String(50), index=True)
    source_ip = Column(String(50), index=True)
    target_identifier = Column(String(255), index=True)
    severity = Column(String(20), index=True)
    confidence = Column(Float)
    timestamp = Column(DateTime, index=True)
    created_at = Column(DateTime, default=datetime.now)
    
    __table_args__ = (
        Index('idx_deception_type_timestamp', 'event_type', 'timestamp'),
        Index('idx_deception_source_timestamp', 'source_ip', 'timestamp'),
    )

class PersistenceLayer:
    def __init__(self, database_url: str = 'sqlite:///threat_detection.db'):
        self.engine = create_engine(database_url, echo=False)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        
    def save_alert(self, alert_data: Dict[str, Any]) -> bool:
        try:
            session = self.Session()
            alert = AlertModel(
                id=hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:50],
                alert_id=alert_data.get('alert_id'),
                title=alert_data.get('title'),
                severity=alert_data.get('severity'),
                event_type=alert_data.get('event_type'),
                source_ip=alert_data.get('source_ip'),
                destination_ip=alert_data.get('destination_ip'),
                timestamp=datetime.fromisoformat(alert_data.get('timestamp', datetime.now().isoformat())),
                description=alert_data.get('description'),
                confidence=alert_data.get('confidence', 0),
                raw_data=json.dumps(alert_data)
            )
            session.add(alert)
            session.commit()
            session.close()
            return True
        except Exception as e:
            return False
    
    def get_alerts_by_severity(self, severity: str, limit: int = 100) -> List[Dict]:
        session = self.Session()
        alerts = session.query(AlertModel).filter_by(severity=severity).order_by(AlertModel.timestamp.desc()).limit(limit).all()
        session.close()
        return [self._alert_to_dict(a) for a in alerts]
    
    def get_alerts_by_timeframe(self, hours: int = 24, limit: int = 1000) -> List[Dict]:
        session = self.Session()
        cutoff_time = datetime.now() - timedelta(hours=hours)
        alerts = session.query(AlertModel).filter(AlertModel.timestamp >= cutoff_time).order_by(AlertModel.timestamp.desc()).limit(limit).all()
        session.close()
        return [self._alert_to_dict(a) for a in alerts]
    
    def save_case(self, case_data: Dict[str, Any]) -> bool:
        try:
            session = self.Session()
            case = CaseModel(
                id=hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:50],
                case_id=case_data.get('case_id'),
                title=case_data.get('title'),
                case_type=case_data.get('case_type'),
                severity=case_data.get('severity'),
                status=case_data.get('status', 'open'),
                assigned_to=case_data.get('assigned_to'),
                description=case_data.get('description')
            )
            session.add(case)
            session.commit()
            session.close()
            return True
        except:
            return False
    
    def get_open_cases(self) -> List[Dict]:
        session = self.Session()
        cases = session.query(CaseModel).filter_by(status='open').order_by(CaseModel.created_at.desc()).all()
        session.close()
        return [self._case_to_dict(c) for c in cases]
    
    def save_threat_intel(self, intel_data: Dict[str, Any]) -> bool:
        try:
            session = self.Session()
            intel = ThreatIntelModel(
                id=hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:50],
                indicator_type=intel_data.get('indicator_type'),
                indicator_value=intel_data.get('indicator_value'),
                threat_level=intel_data.get('threat_level'),
                confidence=intel_data.get('confidence', 0),
                source=intel_data.get('source'),
                last_seen=datetime.now(),
                description=intel_data.get('description')
            )
            session.add(intel)
            session.commit()
            session.close()
            return True
        except:
            return False
    
    def save_user_activity(self, activity_data: Dict[str, Any]) -> bool:
        try:
            session = self.Session()
            activity = UserActivityModel(
                id=hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:50],
                user_id=activity_data.get('user_id'),
                username=activity_data.get('username'),
                activity_type=activity_data.get('activity_type'),
                resource=activity_data.get('resource'),
                action=activity_data.get('action'),
                timestamp=datetime.fromisoformat(activity_data.get('timestamp', datetime.now().isoformat())),
                source_ip=activity_data.get('source_ip'),
                risk_score=activity_data.get('risk_score', 0)
            )
            session.add(activity)
            session.commit()
            session.close()
            return True
        except:
            return False
    
    def get_user_activities(self, user_id: str, days: int = 7) -> List[Dict]:
        session = self.Session()
        cutoff_time = datetime.now() - timedelta(days=days)
        activities = session.query(UserActivityModel).filter(
            UserActivityModel.user_id == user_id,
            UserActivityModel.timestamp >= cutoff_time
        ).order_by(UserActivityModel.timestamp.desc()).all()
        session.close()
        return [self._activity_to_dict(a) for a in activities]
    
    def save_incident(self, incident_data: Dict[str, Any]) -> bool:
        try:
            session = self.Session()
            incident = IncidentModel(
                id=hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:50],
                incident_id=incident_data.get('incident_id'),
                title=incident_data.get('title'),
                description=incident_data.get('description'),
                severity=incident_data.get('severity'),
                alert_count=incident_data.get('alert_count', 0),
                affected_systems=incident_data.get('affected_systems', 0),
                detected_at=datetime.fromisoformat(incident_data.get('detected_at', datetime.now().isoformat()))
            )
            session.add(incident)
            session.commit()
            session.close()
            return True
        except:
            return False
    
    def get_active_incidents(self) -> List[Dict]:
        session = self.Session()
        incidents = session.query(IncidentModel).filter_by(status='open').order_by(IncidentModel.detected_at.desc()).all()
        session.close()
        return [self._incident_to_dict(i) for i in incidents]
    
    def save_rule(self, rule_data: Dict[str, Any]) -> bool:
        try:
            session = self.Session()
            rule = RuleModel(
                id=hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:50],
                rule_id=rule_data.get('rule_id'),
                name=rule_data.get('name'),
                rule_type=rule_data.get('rule_type'),
                severity=rule_data.get('severity'),
                status=rule_data.get('status', 'active')
            )
            session.add(rule)
            session.commit()
            session.close()
            return True
        except:
            return False
    
    def save_deception_event(self, event_data: Dict[str, Any]) -> bool:
        try:
            session = self.Session()
            event = DeceptionEventModel(
                id=hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:50],
                event_id=event_data.get('event_id'),
                event_type=event_data.get('event_type'),
                source_ip=event_data.get('source_ip'),
                target_identifier=event_data.get('target_identifier'),
                severity=event_data.get('severity'),
                confidence=event_data.get('confidence', 0),
                timestamp=datetime.fromisoformat(event_data.get('timestamp', datetime.now().isoformat()))
            )
            session.add(event)
            session.commit()
            session.close()
            return True
        except:
            return False
    
    def cleanup_old_data(self, days: int = 90) -> int:
        session = self.Session()
        cutoff_time = datetime.now() - timedelta(days=days)
        
        alert_count = session.query(AlertModel).filter(AlertModel.created_at < cutoff_time).delete()
        activity_count = session.query(UserActivityModel).filter(UserActivityModel.created_at < cutoff_time).delete()
        
        session.commit()
        session.close()
        
        return alert_count + activity_count
    
    def _alert_to_dict(self, alert: AlertModel) -> Dict:
        return {
            'alert_id': alert.alert_id,
            'title': alert.title,
            'severity': alert.severity,
            'event_type': alert.event_type,
            'source_ip': alert.source_ip,
            'destination_ip': alert.destination_ip,
            'timestamp': alert.timestamp.isoformat(),
            'confidence': alert.confidence
        }
    
    def _case_to_dict(self, case: CaseModel) -> Dict:
        return {
            'case_id': case.case_id,
            'title': case.title,
            'case_type': case.case_type,
            'severity': case.severity,
            'status': case.status,
            'assigned_to': case.assigned_to
        }
    
    def _activity_to_dict(self, activity: UserActivityModel) -> Dict:
        return {
            'user_id': activity.user_id,
            'username': activity.username,
            'activity_type': activity.activity_type,
            'resource': activity.resource,
            'action': activity.action,
            'timestamp': activity.timestamp.isoformat(),
            'source_ip': activity.source_ip,
            'risk_score': activity.risk_score
        }
    
    def _incident_to_dict(self, incident: IncidentModel) -> Dict:
        return {
            'incident_id': incident.incident_id,
            'title': incident.title,
            'severity': incident.severity,
            'status': incident.status,
            'alert_count': incident.alert_count
        }
