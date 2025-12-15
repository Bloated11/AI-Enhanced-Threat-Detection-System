#!/usr/bin/env python3

import os
from config import get_config
from pathlib import Path

config = get_config()

print("=" * 80)
print("DATABASE CONFIGURATION")
print("=" * 80)
print(f"\nDatabase Type: SQLite (Lightweight, file-based)")
print(f"Database URL: {config.DATABASE_URL}")
print(f"Base Directory: {config.BASE_DIR}")

db_path = config.BASE_DIR / "threat_detection.db"
print(f"Database File Path: {db_path}")
print(f"Database File Exists: {db_path.exists()}")

if db_path.exists():
    db_size = os.path.getsize(db_path)
    print(f"Database File Size: {db_size} bytes")

print("\n" + "=" * 80)
print("INITIALIZING APPLICATION")
print("=" * 80)

from app_v3 import app, db

print("[OK] Flask application initialized")
print("[OK] Database manager created")

if db_path.exists():
    db_size = os.path.getsize(db_path)
    print(f"[OK] Database file size: {db_size} bytes")

print("\n" + "=" * 80)
print("DATABASE STATISTICS")
print("=" * 80)

try:
    stats = db.get_statistics(days=1)
    print(f"\nAlerts (last 24 hours):")
    print(f"  - Total: {stats['total_alerts']}")
    print(f"  - Critical: {stats['critical']}")
    print(f"  - High: {stats['high']}")
    print(f"  - Acknowledged: {stats['acknowledged']}")
    print(f"  - Unacknowledged: {stats['unacknowledged']}")
except Exception as e:
    print(f"Error retrieving statistics: {e}")

print("\n" + "=" * 80)
print("API ENDPOINTS CONFIGURED")
print("=" * 80)

api_routes = []
for rule in app.url_map.iter_rules():
    if '/api' in rule.rule:
        api_routes.append(rule.rule)

api_routes_sorted = sorted(set(api_routes))
print(f"\nTotal API endpoints: {len(api_routes_sorted)}\n")

for i, route in enumerate(api_routes_sorted[:10], 1):
    print(f"  {i:2d}. {route}")

if len(api_routes_sorted) > 10:
    print(f"  ... and {len(api_routes_sorted) - 10} more endpoints")

print("\n" + "=" * 80)
print("READY TO START")
print("=" * 80)
print("\nRun the Flask server with:")
print("  python app_v3.py")
print("\nAccess the API at:")
print("  http://localhost:5000")
print("\nCheck API status with:")
print("  curl http://localhost:5000/api/alerts")
print("=" * 80)
