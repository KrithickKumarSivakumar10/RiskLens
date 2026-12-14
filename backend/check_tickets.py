import json
from app.ticketing.github_ticket import auto_ticket_top_n

with open('output/ranked_findings.json') as f:
    data = json.load(f)

print("--- Using their original documented default (High) ---")
tickets_high = auto_ticket_top_n(data['findings'], repo='demo/repo', n=10, min_band='High')
print(f'Tickets created: {len(tickets_high)}')

print()
print("--- Using the fixed default (Medium) ---")
tickets_medium = auto_ticket_top_n(data['findings'], repo='demo/repo', n=10, min_band='Medium')
print(f'Tickets created: {len(tickets_medium)}')
for t in tickets_medium:
    print(f'  - {t["title"]}')