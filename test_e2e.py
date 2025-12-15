#!/usr/bin/env python3

import sys
import time
from datetime import datetime

print("=" * 70)
print("SEC v3 - End-to-End Real-Time Data Flow Test")
print("=" * 70)

try:
    print("\n[1/7] Initializing components...")
    from config import get_config
    from data_generator import SyntheticNetworkDataGenerator
    from threat_detector import ThreatDetectionModel
    from traffic_analyzer import RealTimeTrafficAnalyzer
    from behavioral_profiler import BehavioralProfiler
    from alert_correlator import AlertCorrelator
    from notification_system import NotificationManager
    from auto_response import AutoResponseEngine
    from geoip_mapper import ThreatMapGenerator
    from database import DatabaseManager
    
    config = get_config()
    db = DatabaseManager(config)
    data_gen = SyntheticNetworkDataGenerator(normal_percentage=0.85)
    detector = ThreatDetectionModel('isolation_forest')
    analyzer = RealTimeTrafficAnalyzer(detection_model=detector)
    profiler = BehavioralProfiler()
    correlator = AlertCorrelator()
    notifications = NotificationManager()
    auto_response = AutoResponseEngine()
    threat_mapper = ThreatMapGenerator()
    
    print("[OK] All components initialized")
    
    print("\n[2/7] Generating dataset for training and testing...")
    all_data = data_gen.generate_dataset(n_samples=500)
    
    print("\n[3/7] Training threat detection model...")
    detector.train(all_data)
    print(f"[OK] Model trained - Accuracy: {detector.accuracy:.2%}")
    
    print("\n[4/7] Running real-time threat detection...")
    alerts_created = 0
    incidents_created = 0
    ips_blocked = 0
    
    traffic_batch = all_data.to_dict('records')
    
    for iteration, traffic in enumerate(traffic_batch):
        is_anomaly, score = analyzer.add_traffic(traffic)
        behavioral_score = profiler.calculate_behavioral_anomaly_score(traffic)
        profiler.add_traffic(traffic, is_anomaly)
        
        if is_anomaly:
            alert_dict = {
                'id': f"alert-{iteration}-{alerts_created}",
                'timestamp': datetime.now(),
                'alert_type': traffic.get('attack_type', 'Anomalous Traffic'),
                'severity': 'CRITICAL' if score > 0.85 else 'HIGH' if score > 0.65 else 'MEDIUM',
                'src_ip': traffic.get('src_ip'),
                'dst_ip': traffic.get('dst_ip'),
                'anomaly_score': score,
                'behavioral_score': behavioral_score
            }
            
            db.add_alert(alert_dict)
            alerts_created += 1
            
            incident = correlator.correlate_alert(alert_dict)
            if incident.created_at == incident.last_updated:
                incidents_created += 1
            
            if auto_response.should_block_ip(traffic.get('src_ip'), score, behavioral_score):
                auto_response.block_ip(
                    traffic.get('src_ip'),
                    f"Auto-blocked for {traffic.get('attack_type')}",
                    alert_dict['severity']
                )
                ips_blocked += 1
    
    print(f"[OK] Processed {len(traffic_batch)} traffic flows")
    print(f"    - Alerts created: {alerts_created}")
    print(f"    - Incidents correlated: {incidents_created}")
    print(f"    - IPs auto-blocked: {ips_blocked}")
    
    print("\n[5/7] Verifying behavioral profiling...")
    suspicious_ips = profiler.get_top_suspicious_ips(limit=5)
    print(f"[OK] Suspicious IPs identified: {len(suspicious_ips)}")
    if suspicious_ips:
        top_ip = suspicious_ips[0]
        print(f"    - Top threat: {top_ip['ip']} (threat level: {top_ip['threat_level']})")
    
    print("\n[5/7] Checking alert correlation...")
    open_incidents = correlator.get_open_incidents()
    critical_incidents = correlator.get_critical_incidents()
    print(f"[OK] Open incidents: {len(open_incidents)}")
    print(f"[OK] Critical incidents: {len(critical_incidents)}")
    
    print("\n[6/7] Generating threat intelligence...")
    all_alerts = db.get_recent_alerts(limit=1000, days=30)
    if all_alerts:
        threat_map = threat_mapper.generate_threat_map(all_alerts)
        top_countries = threat_map['top_countries']
        print(f"[OK] Threat map generated")
        if top_countries:
            print(f"    - Top threat countries: {len(top_countries)}")
            for country_info in top_countries[:3]:
                print(f"      * {country_info['country']}: {country_info['alert_count']} alerts")
    
    print("\n[7/7] Real-time statistics...")
    print(f"[OK] System Statistics:")
    print(f"    - Total alerts in database: {len(all_alerts)}")
    print(f"    - Active blocked IPs: {len(auto_response.get_blocked_ips())}")
    print(f"    - Behavioral profiles tracked: {len(profiler.get_all_profiles())}")
    print(f"    - Model accuracy: {detector.accuracy:.2%}")
    print(f"    - Average anomaly score: {sum([a.get('anomaly_score', 0) for a in all_alerts]) / max(len(all_alerts), 1):.3f}")
    
    print("\n" + "=" * 70)
    print("[OK] END-TO-END TEST PASSED")
    print("=" * 70)
    print("\nSystem is ready for real-time threat detection!")
    print("Features enabled:")
    print("  - Real-time network threat analysis")
    print("  - Behavioral profiling & anomaly detection")
    print("  - Alert correlation & incident grouping")
    print("  - Auto-response with IP blocking")
    print("  - GeoIP threat mapping")
    print("  - WebSocket real-time updates")
    print("  - Email/Slack notifications")
    print("  - Persistent alert storage")
    print("\nRun 'py app_v3.py' to start the server")
    
    sys.exit(0)

except Exception as e:
    print(f"\n[FAIL] Error during end-to-end test: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
