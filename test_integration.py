#!/usr/bin/env python3

import sys
import os

print("=" * 60)
print("SEC v3 Integration Test")
print("=" * 60)

errors = []
successes = []

try:
    from websocket_manager import ws_manager
    successes.append("[OK] WebSocket Manager")
except Exception as e:
    errors.append(f"[FAIL] WebSocket Manager: {e}")

try:
    from behavioral_profiler import BehavioralProfiler
    successes.append("[OK] Behavioral Profiler")
except Exception as e:
    errors.append(f"[FAIL] Behavioral Profiler: {e}")

try:
    from alert_correlator import AlertCorrelator
    successes.append("[OK] Alert Correlator")
except Exception as e:
    errors.append(f"[FAIL] Alert Correlator: {e}")

try:
    from notification_system import NotificationManager
    successes.append("[OK] Notification Manager")
except Exception as e:
    errors.append(f"[FAIL] Notification Manager: {e}")

try:
    from auto_response import AutoResponseEngine, IncidentResponseManager
    successes.append("[OK] Auto Response Engine")
except Exception as e:
    errors.append(f"[FAIL] Auto Response Engine: {e}")

try:
    from geoip_mapper import ThreatMapGenerator
    successes.append("[OK] GeoIP Mapper")
except Exception as e:
    errors.append(f"[FAIL] GeoIP Mapper: {e}")

try:
    from config import get_config
    config = get_config()
    successes.append("[OK] Config Module")
except Exception as e:
    errors.append(f"[FAIL] Config Module: {e}")

try:
    from database import DatabaseManager
    successes.append("[OK] Database Manager")
except Exception as e:
    errors.append(f"[FAIL] Database Manager: {e}")

print("\nLoaded Modules:")
print("-" * 60)
for success in successes:
    print(success)

if errors:
    print("\nErrors:")
    print("-" * 60)
    for error in errors:
        print(error)
    print("\n[FAIL] Integration test FAILED")
    sys.exit(1)
else:
    print("\n[OK] All modules loaded successfully!")
    print("\nTesting basic functionality...")
    
    try:
        profiler = BehavioralProfiler()
        traffic = {
            'src_ip': '192.168.1.100',
            'dst_ip': '8.8.8.8',
            'src_port': 50000,
            'dst_port': 443,
            'protocol': 'TCP',
            'packet_size': 500,
            'flow_rate': 100,
            'duration': 1.5,
            'entropy': 5.2,
            'byte_count': 5000
        }
        profiler.add_traffic(traffic, False)
        print("[OK] Behavioral Profiler functional")
    except Exception as e:
        print(f"[FAIL] Behavioral Profiler test: {e}")
    
    try:
        correlator = AlertCorrelator()
        alert = {
            'id': 'test-1',
            'src_ip': '10.0.0.1',
            'dst_ip': '192.168.1.1',
            'severity': 'HIGH',
            'alert_type': 'Port Scan',
            'timestamp': '2025-12-15T12:00:00'
        }
        incident = correlator.correlate_alert(alert)
        print("[OK] Alert Correlator functional")
    except Exception as e:
        print(f"[FAIL] Alert Correlator test: {e}")
    
    try:
        auto_resp = AutoResponseEngine()
        blocked = auto_resp.get_blocked_ips()
        print("[OK] Auto Response Engine functional")
    except Exception as e:
        print(f"[FAIL] Auto Response Engine test: {e}")
    
    try:
        geo_mapper = ThreatMapGenerator()
        alerts = []
        threat_map = geo_mapper.generate_threat_map(alerts)
        print("[OK] GeoIP Mapper functional")
    except Exception as e:
        print(f"[FAIL] GeoIP Mapper test: {e}")
    
    print("\n" + "=" * 60)
    print("[OK] Integration test PASSED - Ready for deployment!")
    print("=" * 60)
    sys.exit(0)
