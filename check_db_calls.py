import re

content = open('app_v3.py').read()
matches = re.findall(r'db\.\w+\(', content)
unique_calls = sorted(set(matches))

print("Database method calls in app_v3.py:")
for call in unique_calls:
    print(f"  - {call[:-1]}")
