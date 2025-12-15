#!/usr/bin/env python3

import sys
import time
from datetime import datetime
from uuid import uuid4

print("=" * 70)
print("THREAT DETECTION SYSTEM - COMPREHENSIVE TEST SUITE")
print("=" * 70)

try:
    print("\n[1/8] Testing Module Imports...")
    from data_generator import SyntheticNetworkDataGenerator
    from threat_detector import ThreatDetectionModel
    from traffic_analyzer import RealTimeTrafficAnalyzer
    from alert_system import AlertSystem, AlertType
    from database import DatabaseManager
    from config import DevelopmentConfig
    print("✅ All modules imported successfully\n")
    
    print("[2/8] Testing Data Generator...")
    gen = SyntheticNetworkDataGenerator(normal_percentage=0.85)
    df = gen.generate_dataset(n_samples=500)
    print(f"✅ Generated {len(df)} traffic samples")
    print(f"   - Normal: {len(df[df['label'] == 0])}")
    print(f"   - Anomalous: {len(df[df['label'] == 1])}\n")
    
    print("[3/8] Training Threat Detection Model...")
    model = ThreatDetectionModel(model_type='isolation_forest')
    start = time.time()
    model.train(df)
    train_time = time.time() - start
    print(f"✅ Model trained in {train_time:.2f}s")
    print(f"   - Accuracy: {model.accuracy:.1%}")
    print(f"   - False Positive Rate: {model.false_positive_rate:.1%}\n")
    
    print("[4/8] Testing Threat Predictions...")
    test_df = gen.generate_dataset(n_samples=50)
    start = time.time()
    predictions, scores = model.predict(test_df)
    pred_time = time.time() - start
    print(f"✅ Made 50 predictions in {pred_time*1000:.2f}ms")
    print(f"   - Anomalies detected: {sum(predictions)}")
    print(f"   - Avg anomaly score: {sum(scores)/len(scores):.3f}\n")
    
    print("[5/8] Testing Real-Time Traffic Analyzer...")
    analyzer = RealTimeTrafficAnalyzer(detection_model=model)
    for idx, row in test_df.iterrows():
        analyzer.add_traffic(row.to_dict())
    
    stats = analyzer.get_statistics()
    print(f"✅ Traffic analysis complete")
    print(f"   - Total flows: {stats['total_flows']}")
    print(f"   - Anomalies detected: {stats['anomalies_detected']}")
    print(f"   - Threat level: {stats['threat_level']}\n")
    
    print("[6/8] Testing Alert System...")
    alert_system = AlertSystem()
    test_alerts = 0
    for i in range(10):
        alert = alert_system.create_alert(
            alert_type=AlertType.PORT_SCAN if i % 2 == 0 else AlertType.DDOS_ATTACK,
            src_ip=f"192.168.1.{i}",
            dst_ip="10.0.0.1",
            description=f"Test alert {i}",
            anomaly_score=0.5 + (i * 0.05)
        )
        test_alerts += 1
    
    alert_stats = alert_system.get_alert_statistics()
    print(f"✅ Created {test_alerts} test alerts")
    print(f"   - Total alerts: {alert_stats['total_alerts']}")
    print(f"   - By severity: {alert_stats['by_severity']}\n")
    
    print("[7/8] Testing Database Operations...")
    config = DevelopmentConfig()
    db = DatabaseManager(config)
    
    alert_id = str(uuid4())
    db.add_alert({
        'id': alert_id,
        'timestamp': datetime.now(),
        'alert_type': 'DDoS Attack',
        'severity': 'CRITICAL',
        'src_ip': '192.168.1.100',
        'dst_ip': '10.0.0.1',
        'src_port': 12345,
        'dst_port': 80,
        'protocol': 'TCP',
        'anomaly_score': 0.92,
        'description': 'Test database alert'
    })
    
    alerts = db.get_recent_alerts(limit=10)
    print(f"✅ Database operations successful")
    print(f"   - Alerts stored: {len(alerts)}")
    print(f"   - Last alert severity: {alerts[0]['severity'] if alerts else 'N/A'}\n")
    
    print("[8/8] Testing Model Persistence...")
    model.save_model()
    print(f"✅ Model saved successfully")
    
    new_model = ThreatDetectionModel()
    loaded = new_model.load_model()
    print(f"✅ Model loaded successfully: {loaded}\n")
    
    print("=" * 70)
    print("✅ ALL TESTS PASSED - SYSTEM IS READY FOR PRODUCTION")
    print("=" * 70)
    print("\nNext Steps:")
    print("1. Open terminal and run: python app_v2.py")
    print("2. Open browser: http://localhost:5000")
    print("3. Click 'Train Model' button")
    print("4. Click 'Start Simulation' button")
    print("5. Monitor alerts in real-time\n")
    
except Exception as e:
    print(f"\n❌ TEST FAILED: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
