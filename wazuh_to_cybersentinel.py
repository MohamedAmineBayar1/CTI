#!/usr/bin/env python3
import sys
import json
import requests
from datetime import datetime

# ==============================================================================
# CONFIGURATION - CHANGE THIS
# ==============================================================================
# Replace <YOUR_IP_HERE> with the IP address of the PC running CyberSentinel
# Example: "http://192.168.1.5:5001/api/predict"
CYBERSENTINEL_URL = "http://<YOUR_IP_HERE>:5001/api/predict"
# ==============================================================================

def main():
    # Read the alert from Wazuh (passed as a command line argument file path)
    if len(sys.argv) < 2:
        return
        
    alert_file = sys.argv[1]
    try:
        with open(alert_file, 'r') as f:
            alert_json = json.load(f)
    except Exception as e:
        return

    # Extract relevant fields from Wazuh alert JSON
    rule = alert_json.get('rule', {})
    data = alert_json.get('data', {})
    
    # Map Wazuh groups to CyberSentinel threat categories
    rule_groups = rule.get('groups', [])
    category = "reconnaissance" # Default fallback
    
    # Mapping logic for various attack types
    if any(g in rule_groups for g in ['brute_force', 'authentication_failed', 'attack.t1110', 'sshd']):
        category = "brute_force"
    elif any(g in rule_groups for g in ['exfiltration', 'pci_dss_10.2.7']):
        category = "data_exfiltration"
    elif any(g in rule_groups for g in ['privilege_escalation', 'sudo', 'root_check']):
        category = "privilege_escalation"
    elif any(g in rule_groups for g in ['lateral_movement', 'remote_execution']):
        category = "lateral_movement"
    elif any(g in rule_groups for g in ['scan', 'recon', 'port_scan', 'nmap']):
        category = "reconnaissance"

    # Construct the feature payload expected by CyberSentinel's AI models
    now = datetime.now()
    payload = {
        "rule_id": int(rule.get('id', 0)),
        "rule_level": int(rule.get('level', 1)),
        "rule_group": category,
        "src_ip": alert_json.get('srcip', "0.0.0.0"),
        "dst_ip": alert_json.get('dstip', "0.0.0.0"),
        "agent_name": alert_json.get('agent', {}).get('name', 'wazuh-agent'),
        "failed_attempts": int(data.get('failed_attempts', 0)),
        "bytes_sent": int(data.get('bytes_sent', 0)),
        "hour_of_day": now.hour,
        "is_after_hours": 1 if (now.hour >= 20 or now.hour <= 5) else 0,
        "prev_alerts_24h": 1, # Simplified estimation
        "user_name": data.get('dstuser', 'unknown'),
        "country": "UNKNOWN",
        "process_name": data.get('process_name', 'system'),
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    }

    # Send payload to CyberSentinel for AI prediction and display
    try:
        response = requests.post(CYBERSENTINEL_URL, json=payload, timeout=5)
        response.raise_for_status()
    except Exception as e:
        # Log errors to Wazuh integrations log
        with open('/var/ossec/logs/integrations.log', 'a') as log:
            log.write(f"{datetime.now().isoformat()} - CyberSentinel Integration Error: {str(e)}\n")

if __name__ == "__main__":
    main()
