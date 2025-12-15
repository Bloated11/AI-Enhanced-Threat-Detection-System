#!/usr/bin/env python3

import sys

print("Testing Flask Application Initialization...")
print("=" * 80)

try:
    from app_v3 import app, db
    
    print(f"[OK] Flask app initialized successfully")
    print(f"[OK] Total routes defined: {len(app.url_map._rules)}")
    
    routes = []
    for rule in app.url_map.iter_rules():
        if rule.rule.startswith('/api') or rule.rule.startswith('/'):
            routes.append(rule.rule)
    
    routes_sorted = sorted(set(routes))
    print(f"[OK] Unique endpoint paths: {len(routes_sorted)}")
    
    print("\nKey API Endpoints:")
    print("-" * 80)
    api_routes = [r for r in routes_sorted if '/api' in r]
    for route in api_routes[:15]:
        print(f"  - {route}")
    if len(api_routes) > 15:
        print(f"  ... and {len(api_routes) - 15} more")
    
    print("\n" + "=" * 80)
    print("SUCCESS: Flask application ready to run")
    print("To start the server, run: python app_v3.py")
    print("=" * 80)
    
except Exception as e:
    print(f"FAIL: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
