#!/usr/bin/env python3

import logging
import random
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List
import hashlib

logger = logging.getLogger(__name__)


class RealisticNetworkDataGenerator:
    """Generates realistic multi-source security data streams"""

    def __init__(self):
        self.internal_ips = [f"10.0.{i}.{j}" for i in range(0, 3) for j in range(1, 255)]
        self.external_ips = [f"203.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}" 
                            for _ in range(100)]
        self.domains = [
            "example.com", "malware-c2.ru", "suspicious-domain.io", "legitimate-api.com",
            "github.com", "aws.amazon.com", "office365.com", "google.com",
            "dropbox.com", "slack.com", "pastebin.com", "raw.githubusercontent.com"
        ]
        self.user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "curl/7.68.0", "python-requests/2.25.1", "Go-http-client/1.1",
            "wget/1.20.3", "Powershell/7.0", "wmic", "certutil"
        ]
        self.processes = [
            "explorer.exe", "svchost.exe", "lsass.exe", "services.exe",
            "powershell.exe", "cmd.exe", "rundll32.exe", "notepad.exe",
            "chrome.exe", "firefox.exe", "iexplore.exe", "outlook.exe"
        ]

    def generate_network_flow(self, is_anomalous=False) -> Dict:
        """Generate realistic network flow"""
        if is_anomalous:
            src_ip = random.choice(self.internal_ips)
            dst_ip = random.choice(self.external_ips)
            dst_port = random.choice([4444, 5555, 8888, 9999, 6667, 27017, 3389])
            protocol = random.choice(["TCP", "UDP"])
            packet_size = random.randint(5000, 100000)
            anomaly_score = random.uniform(0.75, 0.99)
            flow_type = random.choice(["port_scan", "brute_force", "data_exfiltration", "c2_beacon"])
        else:
            src_ip = random.choice(self.internal_ips)
            dst_ip = random.choice(self.external_ips) if random.random() > 0.7 else random.choice(self.internal_ips)
            dst_port = random.choice([80, 443, 22, 25, 53, 3306, 5432])
            protocol = random.choice(["TCP", "UDP", "ICMP"])
            packet_size = random.randint(100, 5000)
            anomaly_score = random.uniform(0.0, 0.3)
            flow_type = "normal"

        return {
            "timestamp": datetime.now().isoformat(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": random.randint(49152, 65535),
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_size": packet_size,
            "packets_sent": random.randint(1, 1000),
            "bytes_transferred": packet_size * random.randint(1, 100),
            "duration_seconds": random.randint(1, 3600),
            "entropy": random.uniform(0, 8),
            "anomaly_score": anomaly_score,
            "is_anomalous": is_anomalous,
            "flow_type": flow_type,
            "user_agent": random.choice(self.user_agents) if random.random() > 0.5 else None
        }

    def generate_auth_event(self, is_anomalous=False) -> Dict:
        """Generate authentication event"""
        users = ["admin", "user1", "user2", "user3", "service_account", "guest"]
        
        if is_anomalous:
            event_type = random.choice(["failed_login", "password_spray", "privilege_escalation"])
            attempts = random.randint(5, 20)
            status = "failed"
            anomaly_score = random.uniform(0.7, 0.95)
        else:
            event_type = "successful_login"
            attempts = 1
            status = "successful"
            anomaly_score = random.uniform(0.0, 0.2)

        return {
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "user_id": random.choice(users),
            "username": random.choice(users),
            "source_ip": random.choice(self.internal_ips) if random.random() > 0.3 else random.choice(self.external_ips),
            "target_ip": random.choice(self.internal_ips),
            "status": status,
            "protocol": random.choice(["SSH", "RDP", "LDAP", "Kerberos"]),
            "failed_attempts": attempts if is_anomalous else 0,
            "account_locked": is_anomalous and random.random() > 0.5,
            "anomaly_score": anomaly_score,
            "is_anomalous": is_anomalous
        }

    def generate_dns_event(self, is_anomalous=False) -> Dict:
        """Generate DNS query event"""
        if is_anomalous:
            domain = random.choice(["malware-c2.ru", "command-control.com", "data-exfil.io", "botnet-server.net"])
            query_type = random.choice(["A", "CNAME", "TXT", "MX"])
            anomaly_score = random.uniform(0.7, 0.95)
            event_type = random.choice(["dns_tunneling", "dga_domain", "c2_communication"])
        else:
            domain = random.choice(self.domains)
            query_type = random.choice(["A", "AAAA", "MX"])
            anomaly_score = random.uniform(0.0, 0.2)
            event_type = "normal_dns"

        return {
            "timestamp": datetime.now().isoformat(),
            "source_ip": random.choice(self.internal_ips),
            "domain": domain,
            "query_type": query_type,
            "response_code": random.choice(["NOERROR", "NXDOMAIN", "REFUSED"]) if is_anomalous else "NOERROR",
            "response_ip": f"1.1.1.1" if not is_anomalous else f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}",
            "query_count": random.randint(1, 10) if not is_anomalous else random.randint(50, 500),
            "anomaly_score": anomaly_score,
            "is_anomalous": is_anomalous,
            "event_type": event_type
        }

    def generate_process_event(self, is_anomalous=False) -> Dict:
        """Generate process execution event"""
        if is_anomalous:
            process = random.choice(["powershell.exe", "cmd.exe", "rundll32.exe", "wmic.exe"])
            command = random.choice([
                "powershell -nop -w hidden -c <encoded>",
                "cmd /c tasklist | findstr lsass",
                "rundll32 advapi32.dll ProcessIdToSessionId",
                "wmic process call create \"cmd /c whoami\""
            ])
            anomaly_score = random.uniform(0.7, 0.95)
            event_type = "suspicious_execution"
        else:
            process = random.choice(["notepad.exe", "calc.exe", "wordpad.exe", "mspaint.exe"])
            command = f"{process}"
            anomaly_score = random.uniform(0.0, 0.2)
            event_type = "normal_execution"

        return {
            "timestamp": datetime.now().isoformat(),
            "host": f"workstation-{random.randint(1, 50)}",
            "process": process,
            "process_id": random.randint(100, 10000),
            "parent_process": "explorer.exe",
            "parent_pid": random.randint(100, 5000),
            "command_line": command,
            "user": random.choice(["SYSTEM", "Administrator", "User1", "Service"]),
            "anomaly_score": anomaly_score,
            "is_anomalous": is_anomalous,
            "event_type": event_type
        }

    def generate_file_event(self, is_anomalous=False) -> Dict:
        """Generate file access/modification event"""
        if is_anomalous:
            file_path = random.choice([
                "C:\\Windows\\System32\\samsrv.dll",
                "C:\\Users\\Administrator\\AppData\\Roaming\\microsoft.txt",
                "\\\\internal_server\\admin$\\backup",
                "C:\\ProgramData\\credentials.json"
            ])
            operation = random.choice(["read", "copy", "encrypt", "delete"])
            anomaly_score = random.uniform(0.7, 0.95)
        else:
            file_path = random.choice([
                "C:\\Users\\User1\\Documents\\report.docx",
                "C:\\ProgramFiles\\AppData\\config.ini",
                "C:\\Temp\\download.zip"
            ])
            operation = random.choice(["read", "write", "open", "close"])
            anomaly_score = random.uniform(0.0, 0.2)

        return {
            "timestamp": datetime.now().isoformat(),
            "host": f"workstation-{random.randint(1, 50)}",
            "file_path": file_path,
            "operation": operation,
            "user": random.choice(["SYSTEM", "Administrator", "User1"]),
            "process": random.choice(self.processes),
            "file_size": random.randint(100, 10000000) if operation == "read" else None,
            "anomaly_score": anomaly_score,
            "is_anomalous": is_anomalous
        }

    def generate_dataset(self, n_samples=1000, anomaly_ratio=0.15) -> List[Dict]:
        """Generate complete multi-source dataset"""
        dataset = []
        
        for i in range(n_samples):
            is_anomalous = random.random() < anomaly_ratio
            
            source_type = random.choice(["network", "auth", "dns", "process", "file"])
            
            if source_type == "network":
                event = self.generate_network_flow(is_anomalous)
            elif source_type == "auth":
                event = self.generate_auth_event(is_anomalous)
            elif source_type == "dns":
                event = self.generate_dns_event(is_anomalous)
            elif source_type == "process":
                event = self.generate_process_event(is_anomalous)
            else:
                event = self.generate_file_event(is_anomalous)
            
            event["source_type"] = source_type
            event["event_id"] = hashlib.md5(f"{event['timestamp']}{source_type}{i}".encode()).hexdigest()
            dataset.append(event)
        
        return dataset

    def generate_streaming_data(self, batch_size=10, interval_seconds=1):
        """Generate continuous stream of data (for real-time processing)"""
        while True:
            batch = self.generate_dataset(n_samples=batch_size, anomaly_ratio=0.15)
            for event in batch:
                yield event
            
            import time
            time.sleep(interval_seconds)


class AdvancedAlertGenerator:
    """Generate realistic alert scenarios"""

    def __init__(self):
        self.alert_templates = {
            "port_scan": {
                "title": "Port Scanning Activity Detected",
                "description": "Source IP scanned {count} unique ports in {duration} seconds",
                "severity": "HIGH",
                "tactics": ["Reconnaissance"],
                "techniques": ["Network Service Scanning"]
            },
            "brute_force": {
                "title": "Brute Force Attack",
                "description": "{count} failed login attempts against {target} from {source}",
                "severity": "CRITICAL",
                "tactics": ["Initial Access", "Credential Access"],
                "techniques": ["Credential Stuffing", "Brute Force"]
            },
            "data_exfiltration": {
                "title": "Data Exfiltration",
                "description": "{bytes_mb} MB transferred to external IP {dest_ip}",
                "severity": "CRITICAL",
                "tactics": ["Exfiltration"],
                "techniques": ["Exfiltration Over C2 Channel", "Data Staged"]
            },
            "lateral_movement": {
                "title": "Lateral Movement Detected",
                "description": "Compromised host {source} accessing {count} internal systems",
                "severity": "HIGH",
                "tactics": ["Lateral Movement"],
                "techniques": ["Remote Services", "Internal Spearphishing"]
            },
            "c2_beacon": {
                "title": "C2 Beacon Communication",
                "description": "Potential C2 server communication on port {port} with {count} connections",
                "severity": "CRITICAL",
                "tactics": ["Command and Control"],
                "techniques": ["Application Layer Protocol"]
            },
            "privilege_escalation": {
                "title": "Privilege Escalation Attempt",
                "description": "User {user} attempted to escalate privileges via {method}",
                "severity": "HIGH",
                "tactics": ["Privilege Escalation"],
                "techniques": ["Exploitation for Privilege Escalation"]
            }
        }

    def generate_alert(self, alert_type="port_scan", **kwargs) -> Dict:
        """Generate realistic alert with MITRE ATT&CK context"""
        template = self.alert_templates.get(alert_type, self.alert_templates["port_scan"])
        
        return {
            "timestamp": datetime.now().isoformat(),
            "alert_id": hashlib.md5(f"{alert_type}{datetime.now()}".encode()).hexdigest()[:16],
            "title": template["title"],
            "description": template["description"].format(**kwargs),
            "severity": template["severity"],
            "alert_type": alert_type,
            "mitre_tactics": template["tactics"],
            "mitre_techniques": template["techniques"],
            "source_ip": kwargs.get("source", "192.168.1.100"),
            "destination_ip": kwargs.get("dest_ip", "10.0.0.50"),
            "anomaly_score": random.uniform(0.7, 0.99),
            "confidence": random.uniform(0.75, 0.99),
            "indicators": kwargs.get("indicators", []),
            "enrichment": {
                "reputation": random.choice(["malicious", "suspicious", "unknown"]),
                "threat_intel_match": random.random() > 0.5,
                "previous_incidents": random.randint(0, 5)
            }
        }


if __name__ == "__main__":
    print("=" * 80)
    print("ENHANCED DATA GENERATOR TEST")
    print("=" * 80)

    gen = RealisticNetworkDataGenerator()
    alert_gen = AdvancedAlertGenerator()

    print("\n[1/5] Generating Network Flow Data...")
    normal_flow = gen.generate_network_flow(is_anomalous=False)
    anomalous_flow = gen.generate_network_flow(is_anomalous=True)
    print(f"  Normal: {normal_flow['src_ip']} -> {normal_flow['dst_ip']}:{normal_flow['dst_port']}")
    print(f"  Anomalous: {anomalous_flow['src_ip']} -> {anomalous_flow['dst_ip']}:{anomalous_flow['dst_port']} ({anomalous_flow['flow_type']})")

    print("\n[2/5] Generating Authentication Events...")
    auth = gen.generate_auth_event(is_anomalous=False)
    auth_anomaly = gen.generate_auth_event(is_anomalous=True)
    print(f"  Normal: {auth['username']} login from {auth['source_ip']}")
    print(f"  Anomalous: {auth_anomaly['username']} {auth_anomaly['event_type']} ({auth_anomaly['failed_attempts']} attempts)")

    print("\n[3/5] Generating DNS Events...")
    dns = gen.generate_dns_event(is_anomalous=False)
    dns_anom = gen.generate_dns_event(is_anomalous=True)
    print(f"  Normal: {dns['source_ip']} -> {dns['domain']}")
    print(f"  Anomalous: {dns_anom['source_ip']} -> {dns_anom['domain']} ({dns_anom['event_type']})")

    print("\n[4/5] Generating Process Events...")
    proc = gen.generate_process_event(is_anomalous=False)
    proc_anom = gen.generate_process_event(is_anomalous=True)
    print(f"  Normal: {proc['process']} on {proc['host']}")
    print(f"  Anomalous: {proc_anom['process']} - {proc_anom['command_line'][:50]}...")

    print("\n[5/5] Generating Alerts with MITRE ATT&CK Context...")
    alert1 = alert_gen.generate_alert("port_scan", count=250, duration=300, source="192.168.1.100")
    alert2 = alert_gen.generate_alert("brute_force", count=50, target="sql-server", source="10.0.0.5")
    alert3 = alert_gen.generate_alert("c2_beacon", port=4444, count=100)
    
    for alert in [alert1, alert2, alert3]:
        print(f"  [{alert['severity']}] {alert['title']}")
        print(f"    Tactics: {', '.join(alert['mitre_tactics'])}")

    print("\n" + "=" * 80)
    print("[OK] Enhanced data generation working correctly")
    print("=" * 80)
