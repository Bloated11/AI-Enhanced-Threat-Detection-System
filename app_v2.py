from flask import Flask, render_template, jsonify, request
from functools import wraps
import json
import threading
import time
from datetime import datetime
from uuid import uuid4

from config import get_config
from logger_config import setup_application_logging
from data_generator import SyntheticNetworkDataGenerator
from threat_detector import ThreatDetectionModel
from traffic_analyzer import RealTimeTrafficAnalyzer
from alert_system import AlertSystem, AlertType
from database import DatabaseManager
from packet_capture import PacketCapture

config = get_config()
logger = setup_application_logging()

app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False

db = DatabaseManager(config)
data_generator = SyntheticNetworkDataGenerator(normal_percentage=0.85)
threat_detector = ThreatDetectionModel(model_type='isolation_forest')
alert_system = AlertSystem()
analyzer = RealTimeTrafficAnalyzer(window_size=config.BUFFER_SIZE, detection_model=threat_detector)
packet_capture = PacketCapture()

training_complete = False
simulation_running = False
packet_capture_running = False
simulation_thread = None
cleanup_thread = None

def require_api_key(f):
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
    global training_complete
    try:
        logger.info("Training threat detection model...")
        df_train = data_generator.generate_dataset(n_samples=5000)
        threat_detector.train(df_train)
        threat_detector.save_model()
        training_complete = True
        logger.info(f"Model training complete. Accuracy: {threat_detector.accuracy:.2%}")
    except Exception as e:
        logger.error(f"Model training failed: {e}")
        training_complete = False

def on_traffic_received(traffic_record):
    is_anomaly, score = analyzer.add_traffic(traffic_record)
    
    if is_anomaly:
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
        
        db.add_alert({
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
            'description': alert.description
        })
    
    db.add_traffic_record({
        'id': str(uuid4()),
        'timestamp': datetime.now(),
        'src_ip': traffic_record.get('src_ip'),
        'dst_ip': traffic_record.get('dst_ip'),
        'src_port': traffic_record.get('src_port'),
        'dst_port': traffic_record.get('dst_port'),
        'protocol': traffic_record.get('protocol'),
        'packet_size': traffic_record.get('packet_size'),
        'duration': traffic_record.get('duration', 0),
        'flow_rate': traffic_record.get('flow_rate'),
        'entropy': traffic_record.get('entropy'),
        'byte_count': traffic_record.get('byte_count'),
        'is_anomaly': is_anomaly,
        'anomaly_score': score
    })

def simulate_traffic():
    global simulation_running
    logger.info("Starting traffic simulation...")
    
    while simulation_running:
        try:
            df = data_generator.generate_dataset(n_samples=10)
            
            for idx, row in df.iterrows():
                if not simulation_running:
                    break
                
                traffic_record = row.to_dict()
                on_traffic_received(traffic_record)
                time.sleep(0.05)
        except Exception as e:
            logger.error(f"Simulation error: {e}")
            break
    
    logger.info("Traffic simulation stopped")

def cleanup_old_data():
    global cleanup_thread
    while True:
        try:
            time.sleep(3600)
            deleted = db.cleanup_old_data(config.RETENTION_DAYS)
            logger.info(f"Cleanup: Removed {deleted} old records")
        except Exception as e:
            logger.error(f"Cleanup error: {e}")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/status')
@handle_errors
def get_status():
    return jsonify({
        'training_complete': training_complete,
        'simulation_running': simulation_running,
        'packet_capture_running': packet_capture_running,
        'packet_stats': packet_capture.get_stats()
    })

@app.route('/api/train', methods=['POST'])
@require_api_key
@handle_errors
def train():
    global training_complete
    if not training_complete:
        train_thread = threading.Thread(target=train_model, daemon=True)
        train_thread.start()
        return jsonify({'message': 'Model training started', 'status': 'success'}), 202
    
    return jsonify({'message': 'Model already trained', 'status': 'info'}), 200

@app.route('/api/model/load', methods=['POST'])
@require_api_key
@handle_errors
def load_model():
    global training_complete
    if threat_detector.load_model():
        training_complete = True
        return jsonify({'message': 'Model loaded successfully', 'status': 'success'}), 200
    else:
        return jsonify({'error': 'Failed to load model'}), 400

@app.route('/api/simulation/start', methods=['POST'])
@require_api_key
@handle_errors
def start_simulation():
    global simulation_running, simulation_thread
    
    if not training_complete:
        return jsonify({'error': 'Model not trained yet'}), 400
    
    if not simulation_running:
        simulation_running = True
        simulation_thread = threading.Thread(target=simulate_traffic, daemon=True)
        simulation_thread.start()
        logger.info("Traffic simulation started")
        return jsonify({'message': 'Simulation started', 'status': 'success'}), 200
    
    return jsonify({'message': 'Simulation already running', 'status': 'info'}), 200

@app.route('/api/simulation/stop', methods=['POST'])
@require_api_key
@handle_errors
def stop_simulation():
    global simulation_running
    simulation_running = False
    logger.info("Traffic simulation stopped")
    return jsonify({'message': 'Simulation stopped', 'status': 'success'}), 200

@app.route('/api/capture/start', methods=['POST'])
@require_api_key
@handle_errors
def start_capture():
    global packet_capture_running
    
    if not training_complete:
        return jsonify({'error': 'Model not trained yet'}), 400
    
    if packet_capture.start():
        packet_capture.register_callback(on_traffic_received)
        packet_capture_running = True
        logger.info("Real packet capture started")
        return jsonify({'message': 'Packet capture started', 'status': 'success'}), 200
    else:
        return jsonify({'error': 'Failed to start packet capture'}), 400

@app.route('/api/capture/stop', methods=['POST'])
@require_api_key
@handle_errors
def stop_capture():
    global packet_capture_running
    packet_capture.stop()
    packet_capture_running = False
    logger.info("Packet capture stopped")
    return jsonify({'message': 'Packet capture stopped', 'status': 'success'}), 200

@app.route('/api/statistics')
@handle_errors
def get_statistics():
    stats = analyzer.get_statistics()
    alert_stats = alert_system.get_alert_statistics()
    db_stats = db.get_statistics(days=1)
    
    return jsonify({
        'traffic': stats,
        'alerts': alert_stats,
        'database': db_stats,
        'detection_accuracy': threat_detector.accuracy,
        'false_positive_rate': threat_detector.false_positive_rate
    })

@app.route('/api/alerts')
@handle_errors
def get_alerts():
    limit = request.args.get('limit', 50, type=int)
    days = request.args.get('days', 7, type=int)
    
    if limit > 1000:
        limit = 1000
    
    alerts = db.get_recent_alerts(limit=limit, days=days)
    return jsonify({'alerts': alerts, 'count': len(alerts)})

@app.route('/api/alerts/by-severity/<severity>')
@handle_errors
def get_alerts_by_severity(severity):
    valid_severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    
    if severity.upper() not in valid_severities:
        raise ValueError(f"Invalid severity. Must be one of: {', '.join(valid_severities)}")
    
    limit = request.args.get('limit', 100, type=int)
    alerts = db.get_alerts_by_severity(severity.upper(), limit=limit)
    return jsonify({'alerts': alerts, 'count': len(alerts)})

@app.route('/api/alerts/by-ip/<ip_address>')
@handle_errors
def get_alerts_by_ip(ip_address):
    limit = request.args.get('limit', 100, type=int)
    alerts = db.get_alerts_by_ip(ip_address, limit=limit)
    return jsonify({'alerts': alerts, 'count': len(alerts)})

@app.route('/api/alerts/top-ips')
@handle_errors
def get_top_ips():
    limit = request.args.get('limit', 5, type=int)
    top_ips = analyzer.get_top_malicious_ips(limit)
    return jsonify({
        'top_ips': [{'ip': ip, 'count': count} for ip, count in top_ips],
        'count': len(top_ips)
    })

@app.route('/api/alerts/<alert_id>/acknowledge', methods=['POST'])
@require_api_key
@handle_errors
def acknowledge_alert(alert_id):
    data = request.get_json()
    if not data:
        raise ValueError("Request body must be JSON")
    
    note = data.get('note', '')
    success = db.acknowledge_alert(alert_id, note)
    
    if success:
        logger.info(f"Alert {alert_id} acknowledged")
        return jsonify({'status': 'success', 'message': 'Alert acknowledged'})
    
    return jsonify({'status': 'error', 'message': 'Alert not found'}), 404

@app.route('/api/timeline')
@handle_errors
def get_timeline():
    minutes = request.args.get('minutes', 60, type=int)
    timeline = analyzer.get_timeline_data(minutes)
    return jsonify({'timeline': timeline})

@app.route('/api/health')
def health_check():
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'training_complete': training_complete,
        'simulation_running': simulation_running
    })

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal server error: {error}")
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    logger.info("Initializing Threat Detection System...")
    
    cleanup_thread = threading.Thread(target=cleanup_old_data, daemon=True)
    cleanup_thread.start()
    
    try:
        logger.info(f"Starting Flask on {config.FLASK_HOST}:{config.FLASK_PORT}")
        app.run(
            host=config.FLASK_HOST,
            port=config.FLASK_PORT,
            debug=config.FLASK_DEBUG,
            use_reloader=False
        )
    except KeyboardInterrupt:
        logger.info("Shutting down gracefully...")
        if simulation_running:
            simulation_running = False
        if packet_capture_running:
            packet_capture.stop()
        db.close()
        logger.info("Shutdown complete")
