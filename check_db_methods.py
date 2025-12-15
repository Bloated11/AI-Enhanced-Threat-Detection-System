import database

db = database.DatabaseManager
methods = [m for m in dir(db) if not m.startswith('_') and callable(getattr(db, m))]

print("Available DatabaseManager methods:")
for method in sorted(methods):
    print(f"  - {method}")
