from flask import Flask, render_template, jsonify, request
import json
from data_generator import SyntheticNetworkDataGenerator
from threat_detector import ThreatDetectionModel
from traffic_analyzer import RealTimeTrafficAnalyzer
from alert_system import AlertSystem, AlertType
import threading
import time

app = Flask(__name__)

data_generator = SyntheticNetworkDataGenerator(normal_percentage=0.85)
threat_detector = ThreatDetectionModel(model_type='isolation_forest')
alert_system = AlertSystem()
analyzer = RealTimeTrafficAnalyzer(window_size=100, detection_model=threat_detector)

training_complete = False
simulation_running = False
simulation_thread = None

def train_model():
    global training_complete
    print("Training threat detection model...")
    df_train = data_generator.generate_dataset(n_samples=5000)
    threat_detector.train(df_train)
    training_complete = True
    print("Model training complete!")

def simulate_traffic():
    global simulation_running
    print("Starting traffic simulation...")
    while simulation_running:
        df = data_generator.generate_dataset(n_samples=10)
        
        for idx, row in df.iterrows():
            traffic_record = row.to_dict()
            is_anomaly, score = analyzer.add_traffic(traffic_record)
            
            if is_anomaly:
                attack_type = traffic_record.get('attack_type', 'Anomalous')
                alert_type_map = {
                    'Port Scan': AlertType.PORT_SCAN,
                    'DDoS': AlertType.DDOS_ATTACK,
                    'Data Exfiltration': AlertType.DATA_EXFILTRATION,
                    'Brute Force': AlertType.BRUTE_FORCE,
                }
                alert_type = alert_type_map.get(attack_type, AlertType.ANOMALOUS_TRAFFIC)
                
                alert_system.create_alert(
                    alert_type=alert_type,
                    src_ip=traffic_record.get('src_ip'),
                    dst_ip=traffic_record.get('dst_ip'),
                    description=f"Detected {attack_type} attack",
                    anomaly_score=score
                )
            
            time.sleep(0.1)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/status')
def get_status():
    return jsonify({
        'training_complete': training_complete,
        'simulation_running': simulation_running
    })

@app.route('/api/train', methods=['POST'])
def train():
    global training_complete
    if not training_complete:
        train_model()
    return jsonify({'message': 'Model training started', 'status': 'success'})

@app.route('/api/simulation/start', methods=['POST'])
def start_simulation():
    global simulation_running, simulation_thread
    if not training_complete:
        return jsonify({'error': 'Model not trained yet'}), 400
    
    if not simulation_running:
        simulation_running = True
        simulation_thread = threading.Thread(target=simulate_traffic, daemon=True)
        simulation_thread.start()
        return jsonify({'message': 'Simulation started', 'status': 'success'})
    return jsonify({'message': 'Simulation already running', 'status': 'info'})

@app.route('/api/simulation/stop', methods=['POST'])
def stop_simulation():
    global simulation_running
    simulation_running = False
    return jsonify({'message': 'Simulation stopped', 'status': 'success'})

@app.route('/api/statistics')
def get_statistics():
    stats = analyzer.get_statistics()
    alert_stats = alert_system.get_alert_statistics()
    
    return jsonify({
        'traffic': stats,
        'alerts': alert_stats,
        'detection_accuracy': threat_detector.accuracy
    })

@app.route('/api/alerts')
def get_alerts():
    limit = request.args.get('limit', 20, type=int)
    alerts = alert_system.get_recent_alerts(limit)
    return jsonify({'alerts': alerts})

@app.route('/api/alerts/top-ips')
def get_top_ips():
    limit = request.args.get('limit', 5, type=int)
    top_ips = analyzer.get_top_malicious_ips(limit)
    return jsonify({
        'top_ips': [{'ip': ip, 'count': count} for ip, count in top_ips]
    })

@app.route('/api/alerts/<alert_id>/acknowledge', methods=['POST'])
def acknowledge_alert(alert_id):
    data = request.get_json()
    note = data.get('note', '')
    
    success = alert_system.acknowledge_alert(alert_id, note)
    
    if success:
        return jsonify({'status': 'success', 'message': 'Alert acknowledged'})
    return jsonify({'status': 'error', 'message': 'Alert not found'}), 404

@app.route('/api/timeline')
def get_timeline():
    minutes = request.args.get('minutes', 60, type=int)
    timeline = analyzer.get_timeline_data(minutes)
    return jsonify({'timeline': timeline})

@app.route('/api/alerts/export', methods=['GET'])
def export_alerts():
    filepath = 'alerts_export.json'
    alert_system.export_alerts(filepath)
    return jsonify({'status': 'success', 'filepath': filepath})

if __name__ == '__main__':
    print("AI-Enhanced Threat Detection System")
    print("=" * 50)
    print("Starting Flask server...")
    app.run(debug=True, host='0.0.0.0', port=5000)
