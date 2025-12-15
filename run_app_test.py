#!/usr/bin/env python3

import os
from config import get_config
from pathlib import Path

config = get_config()

print("=" * 80)
print("Database Configuration")
print("=" * 80)
print(f"Database Type: SQLite")
print(f"Database URL: {config.DATABASE_URL}")
print(f"Base Directory: {config.BASE_DIR}")

db_path = config.BASE_DIR / "threat_detection.db"
print(f"Database Path: {db_path}")
print(f"Database Exists: {db_path.exists()}")

print("\n" + "=" * 80)
print("Initializing Flask Application...")
print("=" * 80)

from app_v3 import app, db

print(f"[OK] Flask app initialized")
print(f"[OK] Database manager initialized")

if db_path.exists():
    db_size = os.path.getsize(db_path)
    print(f"[OK] Database file size: {db_size} bytes")

print("\nTesting database connectivity...")
try:
    stats = db.get_statistics(days=1)
    print(f"[OK] Database query successful")
    print(f"    Total alerts (last 24h): {stats['total_alerts']}")
    print(f"    Critical alerts: {stats['critical']}")
    print(f"    High alerts: {stats['high']}")
except Exception as e:
    print(f"[ERROR] Database query failed: {e}")

print("\n" + "=" * 80)
print("Flask Server Starting on http://0.0.0.0:5000")
print("=" * 80)
print("Press CTRL+C to stop the server")
print("=" * 80 + "\n")

try:
    app.run(host='0.0.0.0', port=5000, debug=False)
except KeyboardInterrupt:
    print("\n\nServer stopped")
