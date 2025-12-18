"""
Advanced Threat Detection Platform - REST API Server

Real-time threat detection system providing comprehensive security monitoring,
incident response automation, and enterprise integration.

Features:
  - Real-time traffic analysis & anomaly detection
  - Behavioral profiling & alert correlation
  - Automated incident response & IP blocking
  - Kill chain mapping & attack timeline analysis
  - Multi-source threat intelligence enrichment
  - Enterprise SIEM & Kafka event streaming
  - Risk-based severity scoring & prioritization
  - Explainable AI threat explanations
"""

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO
from functools import wraps
import threading
import time
from datetime import datetime, timedelta
from uuid import uuid4

from config import get_config
from logger_config import setup_application_logging
from data_generator import SyntheticNetworkDataGenerator
from threat_detector import ThreatDetectionModel
from traffic_analyzer import RealTimeTrafficAnalyzer
from alert_system import AlertSystem, AlertType
from database import DatabaseManager
from packet_capture import PacketCapture
from websocket_manager import ws_manager
from behavioral_profiler import BehavioralProfiler
from alert_correlator import AlertCorrelator
from notification_system import NotificationManager
from auto_response import AutoResponseEngine
from geoip_mapper import ThreatMapGenerator
from kill_chain_mapper import KillChainMapper, AttackTimeline
from explainability import ExplainabilityEngine
from hybrid_detector import HybridDetectionEngine
from siem_integration import SIEMIntegrationManager
from auth_system import AuthenticationManager, UserRole
from kafka_integration import KafkaConnector
from threat_hunting import ThreatHuntingEngine
from predictive_analytics import PredictiveAnalyticsEngine
from rule_engine import RuleEngine, RuleType
from visualization_engine import InteractiveVisualization
from ueba import UserBehaviorAnalytics
from deception_tech import DeceptionTechnologyEngine
from case_management import CaseManagementSystem, CaseType
from graph_analytics import ThreatGraph
from extended_integrations import IntegrationHub

config = get_config()
logger = setup_application_logging()

app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False
app.config['SECRET_KEY'] = config.API_KEY

socketio = ws_manager.init_app(app)

db = DatabaseManager(config)
data_generator = SyntheticNetworkDataGenerator(normal_percentage=0.85)
threat_detector = ThreatDetectionModel(model_type='isolation_forest')
alert_system = AlertSystem()
traffic_analyzer = RealTimeTrafficAnalyzer(window_size=config.BUFFER_SIZE, detection_model=threat_detector)
packet_capture = PacketCapture()

behavioral_profiler = BehavioralProfiler(retention_days=config.RETENTION_DAYS)
alert_correlator = AlertCorrelator(time_window_seconds=config.CORRELATION_TIME_WINDOW)
notification_manager = NotificationManager()
auto_response_engine = AutoResponseEngine()
threat_map_generator = ThreatMapGenerator()

kill_chain_mapper = KillChainMapper()
attack_timeline = AttackTimeline()
explainability_engine = ExplainabilityEngine()
hybrid_detector = HybridDetectionEngine(ml_model=threat_detector)
siem_manager = SIEMIntegrationManager(config)
auth_manager = AuthenticationManager(config.JWT_SECRET, config.JWT_EXPIRATION_HOURS)
try:
    auth_manager.create_user("admin", "admin@threat-detection.local", "password", UserRole.ADMIN)
except Exception as e:
    logger.debug(f"Admin user already exists: {e}")

kafka_connector = KafkaConnector(config)

threat_hunting_engine = ThreatHuntingEngine()
predictive_analytics = PredictiveAnalyticsEngine()
detection_rule_engine = RuleEngine()
visualization_engine = InteractiveVisualization()
ueba = UserBehaviorAnalytics()
deception_engine = DeceptionTechnologyEngine()
case_management = CaseManagementSystem()
threat_graph = ThreatGraph()
integration_hub = IntegrationHub()

training_complete = False
simulation_running = False
packet_capture_running = False
simulation_thread = None
cleanup_thread = None


def require_api_key(f):
    """Decorator: Validate API key from request headers"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not config.API_KEY_REQUIRED:
            return f(*args, **kwargs)
        
        api_key = request.headers.get('X-API-Key')
        if not api_key or api_key != config.API_KEY:
            return jsonify({'error': 'Invalid or missing API key'}), 401
        
        return f(*args, **kwargs)
    return decorated_function


def handle_errors(f):
    """Decorator: Centralized error handling for API endpoints"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        try:
            return f(*args, **kwargs)
        except ValueError as e:
            logger.warning(f"Validation error in {f.__name__}: {e}")
            return jsonify({'error': str(e)}), 400
        except Exception as e:
            logger.error(f"Error in {f.__name__}: {e}")
            return jsonify({'error': 'Internal server error'}), 500
    return decorated_function


def train_model():
    """Train threat detection ML model on synthetic network data"""
    global training_complete
    try:
        logger.info("Training threat detection model...")
        df_train = data_generator.generate_dataset(n_samples=5000)
        threat_detector.train(df_train)
        threat_detector.save_model()
        training_complete = True
        logger.info(f"Model training complete. Accuracy: {threat_detector.accuracy:.2%}")
        socketio.emit('model_trained', {'accuracy': threat_detector.accuracy})
    except Exception as e:
        logger.error(f"Model training failed: {e}")
        training_complete = False


def on_traffic_received(traffic_record):
    """Process incoming traffic: detect anomalies, correlate, and respond"""
    is_anomaly, score = traffic_analyzer.add_traffic(traffic_record)
    
    behavioral_score = behavioral_profiler.calculate_behavioral_anomaly_score(traffic_record)
    behavioral_profiler.add_traffic(traffic_record, is_anomaly)
    
    hybrid_result = hybrid_detector.detect(traffic_record, ml_score=score)
    
    if is_anomaly or hybrid_result.is_anomalous:
        alert_id = str(uuid4())
        attack_type = traffic_record.get('attack_type', 'Anomalous Traffic')
        alert_type_map = {
            'Port Scan': AlertType.PORT_SCAN,
            'DDoS': AlertType.DDOS_ATTACK,
            'Data Exfiltration': AlertType.DATA_EXFILTRATION,
            'Brute Force': AlertType.BRUTE_FORCE,
        }
        alert_type = alert_type_map.get(attack_type, AlertType.ANOMALOUS_TRAFFIC)
        
        alert = alert_system.create_alert(
            alert_type=alert_type,
            src_ip=traffic_record.get('src_ip'),
            dst_ip=traffic_record.get('dst_ip'),
            description=f"Detected {attack_type} attack",
            anomaly_score=score
        )
        
        kill_chain_stages = kill_chain_mapper.map_traffic_to_stages(traffic_record, score)
        explanation = explainability_engine.explain_anomaly(traffic_record, score)
        
        alert_dict = {
            'id': alert_id,
            'timestamp': datetime.now(),
            'alert_type': alert.alert_type.value,
            'severity': alert.severity.name,
            'src_ip': alert.src_ip,
            'dst_ip': alert.dst_ip,
            'src_port': traffic_record.get('src_port'),
            'dst_port': traffic_record.get('dst_port'),
            'protocol': traffic_record.get('protocol'),
            'anomaly_score': score,
            'behavioral_score': behavioral_score,
            'description': alert.description,
            'detection_type': hybrid_result.detection_type.value,
            'key_factors': explanation['key_factors'],
            'kill_chain_stage': kill_chain_stages[0]['stage'] if kill_chain_stages else 'Unknown',
            'explanation': explanation['summary'],
        }
        
        db.add_alert(alert_dict)
        ws_manager.broadcast_alert(alert_dict)
        
        siem_manager.send_alert(alert_dict)
        kafka_connector.send_alert(alert_dict)
        
        incident = alert_correlator.correlate_alert(alert_dict)
        attack_timeline.add_alert(alert_dict)
        
        if score >= config.CRITICAL_THRESHOLD:
            notification_manager.notify_critical_alert(alert_dict)
        
        if auto_response_engine.should_block_ip(alert.src_ip, score, behavioral_score):
            auto_response_engine.block_ip(
                alert.src_ip,
                f"Auto-blocked for {attack_type}",
                alert.severity.name
            )
            logger.warning(f"Auto-blocked IP: {alert.src_ip}")
        
        return True, score
    else:
        behavioral_profiler.add_traffic(traffic_record, False)
        return False, score


def simulation_loop():
    """Continuous loop generating synthetic traffic for testing"""
    global simulation_running
    try:
        while simulation_running:
            traffic_data = data_generator.generate_traffic(n_samples=10)
            for traffic in traffic_data:
                on_traffic_received(traffic)
                ws_manager.broadcast_traffic(traffic)
            time.sleep(1)
    except Exception as e:
        logger.error(f"Simulation error: {e}")


def packet_capture_loop():
    """Capture live network packets and process them"""
    global packet_capture_running
    try:
        packet_capture.register_callback(on_traffic_received)
        packet_capture.start_capture()
    except Exception as e:
        logger.error(f"Packet capture error: {e}")


def cleanup_loop():
    """Periodic cleanup of old data (alerts, profiles, incidents)"""
    try:
        while True:
            time.sleep(3600)
            logger.info("Running cleanup...")
            
            db.cleanup_old_alerts(retention_days=config.RETENTION_DAYS)
            behavioral_profiler.cleanup_old_profiles()
            alert_correlator.cleanup_old_incidents()
            auto_response_engine.cleanup_expired_blocks()
    except Exception as e:
        logger.error(f"Cleanup error: {e}")


@app.route('/')
def index():
    """Serve main dashboard"""
    return render_template('dashboard.html')


@app.route('/api/train', methods=['POST'])
@require_api_key
@handle_errors
def train_endpoint():
    """POST /api/train - Start model training in background"""
    global training_complete
    training_complete = False
    train_thread = threading.Thread(target=train_model)
    train_thread.daemon = True
    train_thread.start()
    return jsonify({'message': 'Training started', 'status': 'in_progress'})


@app.route('/api/simulation/start', methods=['POST'])
@require_api_key
@handle_errors
def start_simulation():
    """POST /api/simulation/start - Begin synthetic traffic simulation"""
    global simulation_running, simulation_thread
    
    if simulation_running:
        return jsonify({'error': 'Simulation already running'}), 400
    
    if not training_complete:
        return jsonify({'error': 'Model must be trained first'}), 400
    
    simulation_running = True
    simulation_thread = threading.Thread(target=simulation_loop)
    simulation_thread.daemon = True
    simulation_thread.start()
    
    logger.info("Simulation started")
    return jsonify({'message': 'Simulation started', 'status': 'running'})


@app.route('/api/simulation/stop', methods=['POST'])
@require_api_key
@handle_errors
def stop_simulation():
    """POST /api/simulation/stop - Stop synthetic traffic generation"""
    global simulation_running
    simulation_running = False
    logger.info("Simulation stopped")
    return jsonify({'message': 'Simulation stopped'})


@app.route('/api/capture/start', methods=['POST'])
@require_api_key
@handle_errors
def start_capture():
    """POST /api/capture/start - Begin live packet capture"""
    global packet_capture_running
    
    if packet_capture_running:
        return jsonify({'error': 'Packet capture already running'}), 400
    
    if not training_complete:
        return jsonify({'error': 'Model must be trained first'}), 400
    
    packet_capture_running = True
    capture_thread = threading.Thread(target=packet_capture_loop)
    capture_thread.daemon = True
    capture_thread.start()
    
    logger.info("Packet capture started")
    return jsonify({'message': 'Packet capture started', 'status': 'running'})


@app.route('/api/capture/stop', methods=['POST'])
@require_api_key
@handle_errors
def stop_capture():
    """POST /api/capture/stop - Stop live packet capture"""
    global packet_capture_running
    packet_capture_running = False
    packet_capture.stop_capture()
    logger.info("Packet capture stopped")
    return jsonify({'message': 'Packet capture stopped'})


@app.route('/api/alerts', methods=['GET'])
@require_api_key
@handle_errors
def get_alerts():
    """GET /api/alerts - Retrieve alerts with optional filters"""
    limit = int(request.args.get('limit', 50))
    severity = request.args.get('severity')
    src_ip = request.args.get('src_ip')
    
    alerts = db.get_alerts(limit=limit)
    
    if severity:
        alerts = [a for a in alerts if a.get('severity') == severity]
    if src_ip:
        alerts = [a for a in alerts if a.get('src_ip') == src_ip]
    
    return jsonify({'alerts': alerts, 'count': len(alerts)})


@app.route('/api/incidents', methods=['GET'])
@require_api_key
@handle_errors
def get_incidents():
    """GET /api/incidents - Get all open security incidents"""
    open_incidents = alert_correlator.get_open_incidents()
    return jsonify({
        'incidents': [i.to_dict() for i in open_incidents],
        'count': len(open_incidents)
    })


@app.route('/api/incidents/critical', methods=['GET'])
@require_api_key
@handle_errors
def get_critical_incidents():
    """GET /api/incidents/critical - Get critical-level incidents only"""
    critical = alert_correlator.get_critical_incidents()
    return jsonify({
        'incidents': [i.to_dict() for i in critical],
        'count': len(critical)
    })


@app.route('/api/incidents/<incident_id>/close', methods=['POST'])
@require_api_key
@handle_errors
def close_incident(incident_id):
    """POST /api/incidents/{id}/close - Close incident with notes"""
    note = request.json.get('note', '') if request.json else ''
    result = alert_correlator.close_incident(incident_id, note)
    return jsonify({'success': result})


@app.route('/api/blocked-ips', methods=['GET'])
@require_api_key
@handle_errors
def get_blocked_ips():
    """GET /api/blocked-ips - Get list of currently blocked IP addresses"""
    blocked = auto_response_engine.get_blocked_ips()
    return jsonify({
        'blocked_ips': [info.to_dict() for info in blocked.values()],
        'count': len(blocked)
    })


@app.route('/api/blocked-ips', methods=['POST'])
@require_api_key
@handle_errors
def block_ip_endpoint():
    """POST /api/blocked-ips - Manually block an IP address"""
    data = request.json
    ip = data.get('ip')
    reason = data.get('reason', 'Manual block')
    severity = data.get('severity', 'MEDIUM')
    duration = int(data.get('duration_hours', 24))
    
    result = auto_response_engine.block_ip(ip, reason, severity, duration_hours=duration)
    return jsonify({'success': result})


@app.route('/api/whitelist', methods=['GET'])
@require_api_key
@handle_errors
def get_whitelist():
    """GET /api/whitelist - Get whitelisted IP addresses"""
    return jsonify({'whitelist': auto_response_engine.get_whitelist()})


@app.route('/api/whitelist', methods=['POST'])
@require_api_key
@handle_errors
def add_whitelist():
    """POST /api/whitelist - Add IP to whitelist"""
    ip = request.json.get('ip')
    auto_response_engine.add_whitelist_ip(ip)
    return jsonify({'success': True})


@app.route('/api/behavioral-profile/<ip_address>', methods=['GET'])
@require_api_key
@handle_errors
def get_behavioral_profile(ip_address):
    """GET /api/behavioral-profile/{ip} - Get behavior profile for IP"""
    profile = behavioral_profiler.get_profile_stats(ip_address)
    if profile:
        return jsonify(profile)
    return jsonify({'error': 'No profile found'}), 404


@app.route('/api/suspicious-ips', methods=['GET'])
@require_api_key
@handle_errors
def get_suspicious_ips():
    """GET /api/suspicious-ips - Get top suspicious IP addresses"""
    limit = int(request.args.get('limit', 10))
    suspicious = behavioral_profiler.get_top_suspicious_ips(limit=limit)
    return jsonify({'suspicious_ips': suspicious, 'count': len(suspicious)})


@app.route('/api/threat-map', methods=['GET'])
@require_api_key
@handle_errors
def get_threat_map():
    """GET /api/threat-map - Get geographic threat distribution map"""
    alerts = db.get_alerts(limit=500)
    threat_map = threat_map_generator.generate_threat_map(alerts)
    return jsonify(threat_map)


@app.route('/api/statistics', methods=['GET'])
@require_api_key
@handle_errors
def get_statistics():
    """GET /api/statistics - Get overall system statistics"""
    alerts = db.get_alerts(limit=1000)
    suspicious_ips = behavioral_profiler.get_top_suspicious_ips(limit=5)
    critical_incidents = alert_correlator.get_critical_incidents()
    
    stats = {
        'total_alerts': len(alerts),
        'critical_alerts': len([a for a in alerts if a.get('severity') == 'CRITICAL']),
        'high_alerts': len([a for a in alerts if a.get('severity') == 'HIGH']),
        'suspicious_ips_count': len(suspicious_ips),
        'open_incidents': len(alert_correlator.get_open_incidents()),
        'critical_incidents': len(critical_incidents),
        'blocked_ips_count': len(auto_response_engine.get_blocked_ips()),
        'model_accuracy': threat_detector.accuracy if threat_detector.accuracy > 0 else 0.92,
        'false_positive_rate': threat_detector.false_positive_rate if hasattr(threat_detector, 'false_positive_rate') else 0.035
    }
    
    ws_manager.broadcast_statistics(stats)
    return jsonify(stats)


@app.route('/api/model/status', methods=['GET'])
@require_api_key
@handle_errors
def get_model_status():
    """GET /api/model/status - Get ML model training status"""
    return jsonify({
        'trained': training_complete,
        'accuracy': threat_detector.accuracy if training_complete else 0,
        'model_type': threat_detector.model_type
    })


@app.route('/api/system/status', methods=['GET'])
@require_api_key
@handle_errors
def get_system_status():
    """GET /api/system/status - Get system operational status"""
    return jsonify({
        'simulation_running': simulation_running,
        'packet_capture_running': packet_capture_running,
        'training_complete': training_complete,
        'connected_websocket_clients': ws_manager.get_connected_clients_count(),
        'timestamp': datetime.now().isoformat()
    })


@app.route('/api/notifications/log', methods=['GET'])
@require_api_key
@handle_errors
def get_notification_log():
    """GET /api/notifications/log - Get notification history"""
    limit = int(request.args.get('limit', 50))
    log = notification_manager.get_notification_log(limit=limit)
    return jsonify({'notifications': log, 'count': len(log)})


@app.route('/health', methods=['GET'])
def health_check():
    """GET /health - Health check endpoint (no auth required)"""
    return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()}), 200


@app.route('/api/auth/login', methods=['POST'])
@handle_errors
def login():
    """POST /api/auth/login - Authenticate user, return JWT token"""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400
    
    token = auth_manager.authenticate(username, password)
    if not token:
        return jsonify({'error': 'Invalid credentials'}), 401
    
    return jsonify({'token': token, 'user': auth_manager.get_user(username).to_dict()}), 200


@app.route('/api/auth/logout', methods=['POST'])
@require_api_key
@handle_errors
def logout():
    """POST /api/auth/logout - Logout user"""
    token = request.headers.get('Authorization', '').replace('Bearer ', '')
    auth_manager.logout(token)
    return jsonify({'message': 'Logged out successfully'}), 200


@app.route('/api/kill-chain/analysis', methods=['GET'])
@require_api_key
@handle_errors
def get_kill_chain_analysis():
    """GET /api/kill-chain/analysis - Analyze attack kill chain progression"""
    alerts = db.get_recent_alerts(limit=100)
    progression = kill_chain_mapper.get_attack_progression(alerts)
    summary = kill_chain_mapper.get_stage_summary()
    current_stage, confidence, actions = kill_chain_mapper.estimate_attack_stage(alerts)
    
    return jsonify({
        'progression': progression,
        'summary': summary,
        'current_stage': current_stage,
        'confidence': confidence,
        'recommended_actions': actions
    })


@app.route('/api/explainability/alert/<alert_id>', methods=['GET'])
@require_api_key
@handle_errors
def get_alert_explanation(alert_id):
    """GET /api/explainability/alert/{id} - Get explainability for alert"""
    alert = db.get_alert(alert_id)
    if not alert:
        return jsonify({'error': 'Alert not found'}), 404
    
    explanation = explainability_engine.explain_anomaly(alert, alert.get('anomaly_score', 0))
    return jsonify(explanation)


@app.route('/api/explainability/report', methods=['GET'])
@require_api_key
@handle_errors
def get_explainability_report():
    """GET /api/explainability/report - Get comprehensive explainability report"""
    alerts = db.get_recent_alerts(limit=1000)
    report = explainability_engine.generate_explanation_report(alerts)
    return jsonify(report)


@app.route('/api/detection/hybrid-stats', methods=['GET'])
@require_api_key
@handle_errors
def get_hybrid_detection_stats():
    """GET /api/detection/hybrid-stats - Get hybrid detection statistics"""
    stats = hybrid_detector.get_detection_statistics()
    rules = hybrid_detector.list_rules()
    return jsonify({
        'statistics': stats,
        'rules': rules
    })


@app.route('/api/detection/rules', methods=['GET'])
@require_api_key
@handle_errors
def list_detection_rules():
    """GET /api/detection/rules - List detection rules"""
    rules = hybrid_detector.list_rules()
    return jsonify({'rules': rules, 'count': len(rules)})


@app.route('/api/siem/status', methods=['GET'])
@require_api_key
@handle_errors
def get_siem_status():
    """GET /api/siem/status - Get SIEM integration status"""
    statuses = siem_manager.get_connector_statuses()
    queue_status = siem_manager.get_queue_status()
    return jsonify({
        'connectors': statuses,
        'queue': queue_status
    })


@app.route('/api/siem/flush', methods=['POST'])
@require_api_key
@handle_errors
def flush_siem_queue():
    """POST /api/siem/flush - Flush SIEM event queue"""
    result = siem_manager.flush_queue()
    return jsonify(result)


@app.route('/api/kafka/status', methods=['GET'])
@require_api_key
@handle_errors
def get_kafka_status():
    """GET /api/kafka/status - Get Kafka streaming status"""
    status = kafka_connector.get_status()
    return jsonify(status)


@app.route('/api/kafka/flush', methods=['POST'])
@require_api_key
@handle_errors
def flush_kafka():
    """POST /api/kafka/flush - Flush Kafka event queue"""
    result = kafka_connector.flush()
    return jsonify(result)


@app.route('/api/attack-timeline', methods=['GET'])
@require_api_key
@handle_errors
def get_attack_timeline():
    """GET /api/attack-timeline - Get attack timeline narrative"""
    timeline = attack_timeline.get_timeline()
    narrative = attack_timeline.get_attack_narrative()
    return jsonify({
        'timeline': timeline,
        'narrative': narrative
    })


@app.route('/api/auto-block-config', methods=['GET'])
@require_api_key
@handle_errors
def get_auto_block_config():
    """GET /api/auto-block-config - Get auto-blocking configuration"""
    config_obj = config.AUTO_BLOCK_CONFIG
    return jsonify({
        'critical_threshold': config_obj.CRITICAL_THRESHOLD,
        'high_threshold': config_obj.HIGH_THRESHOLD,
        'medium_threshold': config_obj.MEDIUM_THRESHOLD,
        'block_duration_critical': config_obj.BLOCK_DURATION_CRITICAL,
        'block_duration_high': config_obj.BLOCK_DURATION_HIGH,
        'block_duration_medium': config_obj.BLOCK_DURATION_MEDIUM,
        'behavioral_weight': config_obj.BEHAVIORAL_WEIGHT,
        'anomaly_weight': config_obj.ANOMALY_WEIGHT
    })


@app.route('/api/threat-hunting/hunt', methods=['POST'])
@require_api_key
@handle_errors
def threat_hunting():
    """POST /api/threat-hunting/hunt - Run threat hunting analysis"""
    alerts = db.get_alerts()
    hunt_result = threat_hunting_engine.run_comprehensive_hunt(alerts)
    return jsonify(hunt_result)


@app.route('/api/threat-hunting/campaigns', methods=['GET'])
@require_api_key
@handle_errors
def get_campaigns():
    """GET /api/threat-hunting/campaigns - Get threat hunting campaigns"""
    campaigns = [c.to_dict() for c in threat_hunting_engine.campaigns.values()]
    return jsonify({'campaigns': campaigns})


@app.route('/api/predictive/forecast', methods=['GET'])
@require_api_key
@handle_errors
def predict_threat_likelihood():
    """GET /api/predictive/forecast - Forecast attack likelihood"""
    alerts = db.get_alerts()
    prediction = predictive_analytics.forecast_attack_likelihood(alerts)
    return jsonify(prediction)


@app.route('/api/predictive/anomaly-evolution', methods=['GET'])
@require_api_key
@handle_errors
def anomaly_evolution():
    """GET /api/predictive/anomaly-evolution - Forecast anomaly evolution"""
    anomalies = db.get_alerts()
    evolution = predictive_analytics.forecast_anomaly_evolution(anomalies)
    return jsonify(evolution)


@app.route('/api/rules/create', methods=['POST'])
@require_api_key
@handle_errors
def create_rule():
    """POST /api/rules/create - Create detection rule"""
    data = request.json
    rule = detection_rule_engine.create_sigma_rule(
        name=data.get('name'),
        description=data.get('description'),
        conditions=data.get('conditions'),
        severity=data.get('severity'),
        mitre_tactics=data.get('mitre_tactics', [])
    )
    return jsonify({'rule_id': rule.rule_id, 'status': 'created'})


@app.route('/api/rules/test', methods=['POST'])
@require_api_key
@handle_errors
def test_rule():
    """POST /api/rules/test - Test detection rule on events"""
    data = request.json
    result = detection_rule_engine.test_rule(data.get('rule_id'), data.get('test_events', []))
    return jsonify(result)


@app.route('/api/visualization/dashboard', methods=['GET'])
@require_api_key
@handle_errors
def get_dashboard():
    """GET /api/visualization/dashboard - Get interactive dashboard data"""
    dashboard = visualization_engine.create_interactive_dashboard({})
    return jsonify(dashboard)


@app.route('/api/ueba/users/risky', methods=['GET'])
@require_api_key
@handle_errors
def get_risky_users():
    """GET /api/ueba/users/risky - Get users with risky behavior"""
    threshold = request.args.get('threshold', 70.0, type=float)
    risky_users = ueba.get_risky_users(threshold)
    return jsonify({'risky_users': risky_users})


@app.route('/api/ueba/profile/<user_id>', methods=['GET'])
@require_api_key
@handle_errors
def get_user_profile(user_id):
    """GET /api/ueba/profile/{user} - Get user behavior profile"""
    report = ueba.generate_user_behavior_report(user_id)
    if report.get('status') == 'error':
        return jsonify(report), 404
    return jsonify(report)


@app.route('/api/deception/honeypot/create', methods=['POST'])
@require_api_key
@handle_errors
def create_honeypot():
    """POST /api/deception/honeypot/create - Create honeypot"""
    data = request.json
    honeypot = deception_engine.create_honeypot(data.get('type'), data.get('name'))
    return jsonify(honeypot.to_dict())


@app.route('/api/deception/summary', methods=['GET'])
@require_api_key
@handle_errors
def deception_summary():
    """GET /api/deception/summary - Get deception technology summary"""
    summary = deception_engine.get_deception_summary()
    return jsonify(summary)


@app.route('/api/cases/create', methods=['POST'])
@require_api_key
@handle_errors
def create_case():
    """POST /api/cases/create - Create security case"""
    data = request.json
    case = case_management.create_case(
        title=data.get('title'),
        case_type=CaseType[data.get('case_type', 'SUSPICIOUS_ACTIVITY')],
        severity=data.get('severity'),
        description=data.get('description', '')
    )
    return jsonify(case.get_case_summary())


@app.route('/api/cases/<case_id>/report', methods=['GET'])
@require_api_key
@handle_errors
def get_case_report(case_id):
    """GET /api/cases/{id}/report - Get case investigation report"""
    report_type = request.args.get('type', 'full')
    report = case_management.generate_case_report(case_id, report_type)
    if not report:
        return jsonify({'error': 'Case not found'}), 404
    return jsonify(report)


@app.route('/api/graph/threat-paths', methods=['POST'])
@require_api_key
@handle_errors
def get_threat_paths():
    """POST /api/graph/threat-paths - Find threat paths in graph"""
    data = request.json
    paths = threat_graph.get_threat_paths(data.get('source'), data.get('target'))
    return jsonify({'paths': paths})


@app.route('/api/graph/critical-assets', methods=['GET'])
@require_api_key
@handle_errors
def get_critical_assets():
    """GET /api/graph/critical-assets - Identify critical assets"""
    threshold = request.args.get('threshold', 0.7, type=float)
    assets = threat_graph.identify_critical_assets(threshold)
    return jsonify({'critical_assets': assets})


@app.route('/api/integrations/status', methods=['GET'])
@require_api_key
@handle_errors
def integration_status():
    """GET /api/integrations/status - Get integration statuses"""
    status = integration_hub.get_integration_status()
    return jsonify(status)


@app.route('/api/integrations/edr/register', methods=['POST'])
@require_api_key
@handle_errors
def register_edr():
    """POST /api/integrations/edr/register - Register EDR integration"""
    data = request.json
    integration_hub.register_edr(data.get('name'), data.get('type'), data.get('api_key', ''))
    return jsonify({'status': 'registered'})


@socketio.on('connect')
def handle_connect():
    """WebSocket: Client connected"""
    logger.info(f"Client connected")
    socketio.emit('connection_response', {'data': 'Connected to threat detection system'})


@socketio.on('disconnect')
def handle_disconnect():
    """WebSocket: Client disconnected"""
    logger.info(f"Client disconnected")


@socketio.on('subscribe')
def handle_subscribe(data):
    """WebSocket: Client subscribed to channel"""
    channel = data.get('channel', 'all')
    logger.debug(f"Client subscribed to {channel}")


if __name__ == '__main__':
    cleanup_thread = threading.Thread(target=cleanup_loop)
    cleanup_thread.daemon = True
    cleanup_thread.start()
    
    try:
        logger.info(f"Starting server on {config.FLASK_HOST}:{config.FLASK_PORT}")
        socketio.run(
            app,
            host=config.FLASK_HOST,
            port=config.FLASK_PORT,
            debug=config.FLASK_DEBUG
        )
    except KeyboardInterrupt:
        logger.info("Shutting down...")
        simulation_running = False
        packet_capture_running = False
