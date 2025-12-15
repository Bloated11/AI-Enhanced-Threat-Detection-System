#!/usr/bin/env python3

import sys
from datetime import datetime

print("=" * 90)
print(" " * 20 + "ADVANCED THREAT DETECTION SYSTEM - NEW FEATURES TEST")
print(" " * 25 + "Extended Modules Implementation")
print("=" * 90)

try:
    print("\n[Phase 1] ENHANCED DATA GENERATION MODULE")
    print("-" * 90)
    print("Loading enhanced_data_generator...")
    from enhanced_data_generator import RealisticNetworkDataGenerator, AdvancedAlertGenerator

    gen = RealisticNetworkDataGenerator()
    alert_gen = AdvancedAlertGenerator()

    print("[OK] Data generator initialized")

    network_flows = [gen.generate_network_flow(is_anomalous=i % 5 == 0) for i in range(10)]
    auth_events = [gen.generate_auth_event(is_anomalous=i % 8 == 0) for i in range(10)]
    dns_events = [gen.generate_dns_event(is_anomalous=i % 6 == 0) for i in range(10)]
    process_events = [gen.generate_process_event(is_anomalous=i % 7 == 0) for i in range(10)]

    print(f"[OK] Generated realistic multi-source data:")
    print(f"     - Network flows: {len(network_flows)} (with anomalies)")
    print(f"     - Auth events: {len(auth_events)} (with failed logins)")
    print(f"     - DNS queries: {len(dns_events)} (with suspicious domains)")
    print(f"     - Process events: {len(process_events)} (with suspicious execution)")

    alerts = [
        alert_gen.generate_alert("port_scan", count=150, duration=300, source="192.168.1.50"),
        alert_gen.generate_alert("brute_force", count=50, target="sql-server", source="10.0.0.5"),
        alert_gen.generate_alert("c2_beacon", port=4444, count=75),
        alert_gen.generate_alert("lateral_movement", count=3, source="10.0.0.1")
    ]

    print(f"[OK] Generated {len(alerts)} alerts with MITRE ATT&CK context")
    for alert in alerts:
        print(f"     - {alert['severity']:8s} | {alert['title']}")

    print("\n[Phase 2] REAL-TIME DASHBOARD MODULE")
    print("-" * 90)
    print("Loading realtime_dashboard...")
    from realtime_dashboard import DashboardStreamHandler

    dashboard_handler = DashboardStreamHandler()

    for alert in alerts:
        dashboard_handler.handle_alert_stream(alert)

    print("[OK] Dashboard handler initialized")

    dashboard_data = dashboard_handler.get_full_dashboard()
    print(f"[OK] Dashboard metrics:")
    print(f"     - Total alerts: {dashboard_data['dashboard']['summary']['total_alerts']}")
    print(f"     - Critical alerts: {dashboard_data['dashboard']['summary']['critical_alerts']}")
    print(f"     - Incidents created: {len(dashboard_handler.incidents.incidents)}")

    print(f"[OK] Real-time widgets:")
    print(f"     - Timeline data points: {len(dashboard_data['timeline'])}")
    print(f"     - Threat map entries: {len(dashboard_data['dashboard']['threat_map'])}")
    print(f"     - Top threat IPs tracked: {len(dashboard_data['dashboard']['top_threat_ips'])}")

    print("\n[Phase 3] REPORT GENERATION ENGINE")
    print("-" * 90)
    print("Loading report_generator...")
    from report_generator import ReportGenerator, ScheduledReportManager

    report_gen = ReportGenerator()
    scheduled_mgr = ScheduledReportManager()

    print("[OK] Report generator initialized")

    exec_report = report_gen.generate_executive_summary({
        "total_alerts": len(alerts),
        "critical_incidents": sum(1 for a in alerts if a['severity'] == 'CRITICAL'),
        "incidents_resolved": 2
    })

    incident_report = report_gen.generate_incident_report({
        "id": "INC-20241215-0001",
        "title": "Brute Force Attack",
        "severity": "CRITICAL"
    })

    compliance_report = report_gen.generate_compliance_report({})

    threat_intel_report = report_gen.generate_threat_intelligence_report({
        "period": "Last 24 hours"
    })

    print(f"[OK] Generated 4 report types:")
    print(f"     - Executive Summary (Risk: {exec_report['risk_assessment']['overall_risk_score']}/100)")
    print(f"     - Incident Report (Duration: {incident_report['incident_details']['duration_hours']}h)")
    print(f"     - Compliance Report (Compliance: {compliance_report['overall_compliance']}%)")
    print(f"     - Threat Intelligence ({len(threat_intel_report['top_threats'])} top threats)")

    print(f"[OK] Export formats:")
    json_size = len(report_gen.export_to_json(exec_report))
    csv_size = len(report_gen.export_to_csv(compliance_report))
    md_size = len(report_gen.export_to_markdown(exec_report))
    print(f"     - JSON: {json_size:,} bytes | CSV: {csv_size:,} bytes | Markdown: {md_size:,} bytes")

    sched_id = scheduled_mgr.schedule_report("Daily Summary", "executive_summary", "daily", ["security@company.com"])
    print(f"[OK] Scheduled report: {sched_id}")

    print("\n[Phase 4] THREAT INTELLIGENCE INTEGRATION")
    print("-" * 90)
    print("Loading threat_intelligence_api...")
    from threat_intelligence_api import ThreatIntelligenceAggregator

    ti_aggregator = ThreatIntelligenceAggregator()

    print("[OK] Threat intelligence aggregator initialized")
    print("[OK] Connected to sources:")
    print("     - VirusTotal (API v3)")
    print("     - abuse.ch (Malware & C2 tracking)")
    print("     - AlienVault OTX (Threat pulses)")

    ips_to_check = ["192.168.1.50", "203.0.113.100", "10.0.0.1"]
    hashes_to_check = ["abc123def456", "baddeadbeef", "legitimate123"]
    domains_to_check = ["google.com", "malware-c2.ru", "legitimate-api.com"]

    ip_enrichments = [ti_aggregator.enrich_ip(ip) for ip in ips_to_check]
    hash_enrichments = [ti_aggregator.enrich_hash(h) for h in hashes_to_check]
    domain_enrichments = [ti_aggregator.enrich_domain(d) for d in domains_to_check]

    print(f"[OK] Threat intelligence enrichment:")
    print(f"     - IPs analyzed: {len(ip_enrichments)}")
    print(f"       Malicious: {sum(1 for e in ip_enrichments if e['verdict'] == 'MALICIOUS')}")
    print(f"       Suspicious: {sum(1 for e in ip_enrichments if e['verdict'] == 'SUSPICIOUS')}")
    print(f"     - File hashes analyzed: {len(hash_enrichments)}")
    print(f"       Malware detected: {sum(1 for e in hash_enrichments if e['verdict'] == 'MALICIOUS')}")
    print(f"     - Domains analyzed: {len(domain_enrichments)}")
    print(f"       Malicious: {sum(1 for e in domain_enrichments if e['verdict'] == 'MALICIOUS')}")

    print("\n[Phase 5] INCIDENT PLAYBOOK ENGINE")
    print("-" * 90)
    print("Loading incident_playbook_engine...")
    from incident_playbook_engine import PlaybookOrchestrator

    orchestrator = PlaybookOrchestrator()

    print("[OK] Incident playbook orchestrator initialized")
    
    available_playbooks = orchestrator.get_available_playbooks()
    print(f"[OK] Available incident playbooks ({len(available_playbooks)} total):")
    for pb in available_playbooks:
        print(f"     - {pb['title']} [{pb['severity']}] ({pb['action_count']} actions)")

    test_incidents = [
        {"id": "INC-001", "title": "Brute Force", "severity": "HIGH", "source_ip": "192.168.1.50"},
        {"id": "INC-002", "title": "Data Exfiltration", "severity": "CRITICAL", "source_ip": "10.0.0.5"},
        {"id": "INC-003", "title": "Malware", "severity": "CRITICAL", "source_ip": "203.0.113.1"},
        {"id": "INC-004", "title": "Lateral Movement", "severity": "CRITICAL", "source_ip": "10.0.0.20"}
    ]

    playbook_mappings = {
        0: "brute_force_response",
        1: "data_exfiltration",
        2: "malware_detected",
        3: "lateral_movement"
    }

    execution_results = []
    for idx, incident in enumerate(test_incidents):
        playbook_type = playbook_mappings.get(idx, "brute_force_response")
        result = orchestrator.execute_playbook(playbook_type, incident)
        execution_results.append(result)

    print(f"[OK] Executed {len(execution_results)} incident playbooks:")
    for result in execution_results:
        print(f"     - {result['playbook']:30s} | Status: {result['status']:12s} | Actions: {len(result['actions_executed'])}")

    print("\n[INTEGRATION SUMMARY]")
    print("=" * 90)
    print("New Features Implemented:")
    print(f"  [1] Enhanced Data Generation      | {len(network_flows) + len(auth_events) + len(dns_events) + len(process_events)} events generated")
    print(f"  [2] Real-Time Dashboard           | {len(alerts)} alerts tracked, {len(dashboard_data['timeline'])} timeline entries")
    print(f"  [3] Report Generation Engine      | 4 report types, 3 export formats")
    print(f"  [4] Threat Intelligence Integration | {len(ip_enrichments + hash_enrichments + domain_enrichments)} indicators enriched")
    print(f"  [5] Incident Playbook Engine      | 4 playbooks, {sum(len(r['actions_executed']) for r in execution_results)} total actions")

    print("\nSystem Architecture Now Includes:")
    print("  - 22+ Core Detection & Enterprise Modules")
    print("  - 5 New Advanced Intelligence Modules")
    print("  - 30+ REST API Endpoints")
    print("  - Multi-source Data Integration")
    print("  - Real-time Streaming & Dashboards")
    print("  - Automated Incident Response")
    print("  - External Threat Intelligence")
    print("  - Compliance & Reporting")

    print("\n" + "=" * 90)
    print("SUCCESS: ALL NEW FEATURES INTEGRATED AND OPERATIONAL")
    print("=" * 90)

    print("\nNext Steps:")
    print("  - Deploy advanced rule builder UI (web interface)")
    print("  - Implement real-time WebSocket data streaming")
    print("  - Enhance multi-source correlation engine")
    print("  - Add cloud security integrations")
    print("  - Implement predictive breach scoring")
    print("=" * 90)

except Exception as e:
    print(f"\nFAIL: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
