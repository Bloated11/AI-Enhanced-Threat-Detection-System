#!/usr/bin/env python3

import sys
print("Testing AI-Enhanced Threat Detection System...")
print("-" * 50)

try:
    print("✓ Testing imports...")
    from data_generator import SyntheticNetworkDataGenerator
    from threat_detector import ThreatDetectionModel
    from traffic_analyzer import RealTimeTrafficAnalyzer
    from alert_system import AlertSystem
    print("✓ All imports successful")
    
    print("\n✓ Generating synthetic data...")
    gen = SyntheticNetworkDataGenerator(normal_percentage=0.85)
    df = gen.generate_dataset(n_samples=100)
    print(f"✓ Generated {len(df)} data points")
    print(f"  - Normal samples: {len(df[df['label'] == 0])}")
    print(f"  - Anomalous samples: {len(df[df['label'] == 1])}")
    
    print("\n✓ Training threat detection model...")
    model = ThreatDetectionModel(model_type='isolation_forest')
    model.train(df)
    print("✓ Model training complete")
    
    print("\n✓ Testing predictions...")
    test_df = gen.generate_dataset(n_samples=10)
    predictions, scores = model.predict(test_df)
    print(f"✓ Predictions made for {len(predictions)} samples")
    print(f"  - Anomalies detected: {sum(predictions)}")
    
    print("\n✓ Testing real-time analyzer...")
    analyzer = RealTimeTrafficAnalyzer(detection_model=model)
    for idx, row in test_df.iterrows():
        is_anomaly, score = analyzer.add_traffic(row.to_dict())
    
    stats = analyzer.get_statistics()
    print(f"✓ Analyzer statistics:")
    print(f"  - Total flows: {stats['total_flows']}")
    print(f"  - Anomalies detected: {stats['anomalies_detected']}")
    print(f"  - Threat level: {stats['threat_level']}")
    
    print("\n✓ Testing alert system...")
    alerts = analyzer.get_recent_alerts(limit=5)
    print(f"✓ Generated {len(alerts)} alerts")
    
    print("\n" + "=" * 50)
    print("✅ All tests passed! System is ready to run.")
    print("=" * 50)
    print("\nTo start the web interface, run:")
    print("  python app.py")
    print("\nThen open http://localhost:5000 in your browser")
    
except Exception as e:
    print(f"\n❌ Error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
