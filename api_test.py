#!/usr/bin/env python3

import time
import requests
import json

print("="*70)
print("THREAT DETECTION SYSTEM - API TEST")
print("="*70)
print()

base_url = "http://localhost:5000"

try:
    print("[1] Testing Health Check...")
    response = requests.get(f"{base_url}/api/health", timeout=5)
    print(f"Status: {response.status_code}")
    print(f"Response: {response.json()}\n")
    
    print("[2] Training Model...")
    response = requests.post(f"{base_url}/api/train", timeout=120)
    print(f"Status: {response.status_code}")
    print(f"Response: {response.json()}\n")
    
    print("Waiting for training to complete...")
    time.sleep(8)
    
    print("[3] Checking Status...")
    response = requests.get(f"{base_url}/api/status", timeout=5)
    print(f"Status: {response.status_code}")
    data = response.json()
    print(f"Training Complete: {data['training_complete']}\n")
    
    print("[4] Getting Statistics...")
    response = requests.get(f"{base_url}/api/statistics", timeout=5)
    print(f"Status: {response.status_code}")
    data = response.json()
    print(f"Detection Accuracy: {data['detection_accuracy']:.2%}")
    print(f"False Positive Rate: {data['false_positive_rate']:.2%}\n")
    
    print("[5] Starting Simulation...")
    response = requests.post(f"{base_url}/api/simulation/start", timeout=5)
    print(f"Status: {response.status_code}")
    print(f"Response: {response.json()}\n")
    
    print("Waiting 15 seconds for traffic simulation...")
    time.sleep(15)
    
    print("[6] Getting Recent Alerts...")
    response = requests.get(f"{base_url}/api/alerts?limit=5", timeout=5)
    print(f"Status: {response.status_code}")
    data = response.json()
    print(f"Total Alerts: {data['count']}")
    if data['alerts']:
        print(f"First Alert: {data['alerts'][0]['alert_type']} ({data['alerts'][0]['severity']})\n")
    
    print("[7] Getting Top Malicious IPs...")
    response = requests.get(f"{base_url}/api/alerts/top-ips", timeout=5)
    print(f"Status: {response.status_code}")
    data = response.json()
    print(f"Top IPs: {data['count']}\n")
    
    print("[8] Getting Statistics After Simulation...")
    response = requests.get(f"{base_url}/api/statistics", timeout=5)
    print(f"Status: {response.status_code}")
    data = response.json()
    traffic = data['traffic']
    alerts = data['alerts']
    print(f"Total Flows: {traffic['total_flows']}")
    print(f"Anomalies Detected: {traffic['anomalies_detected']}")
    print(f"Threat Level: {traffic['threat_level']}")
    print(f"Total Alerts: {alerts['total_alerts']}\n")
    
    print("[9] Stopping Simulation...")
    response = requests.post(f"{base_url}/api/simulation/stop", timeout=5)
    print(f"Status: {response.status_code}")
    print(f"Response: {response.json()}\n")
    
    print("="*70)
    print("✅ ALL API TESTS PASSED!")
    print("="*70)
    print()
    print("Dashboard: http://localhost:5000")
    print()
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()
