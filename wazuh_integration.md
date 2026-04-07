# Integrating Wazuh with CyberSentinel

To enable real-time alerts from your friend's Wazuh Manager into your CyberSentinel dashboard, follow these steps.

### 1. Preparation (CyberSentinel Side)
Make sure your CyberSentinel AI engine is running and accessible on the network.
- **Your IP Address**: Find your local IP (e.g., `192.168.1.5`).
- **Port**: Default is `5001`.

### 2. Create the Custom Integration Script (Wazuh Manager Side)
On your friend's PC (the Wazuh Manager), create a file named `/var/ossec/integrations/custom-cybersentinel.py` with the following content:

```python
#!/usr/bin/env python3
import sys
import json
import requests
from datetime import datetime

# CONFIGURATION
# Replace <YOUR_IP_HERE> with the IP address of your PC running CyberSentinel
CYBERSENTINEL_URL = "http://<YOUR_IP_HERE>:5001/api/predict"

def main():
    # Read the alert from Wazuh
    alert_file = sys.argv[1]
    with open(alert_file, 'r') as f:
        alert_json = json.load(f)

    # Extract relevant fields from Wazuh alert
    rule = alert_json.get('rule', {})
    data = alert_json.get('data', {})
    
    # Map Wazuh groups to CyberSentinel categories
    rule_groups = rule.get('groups', [])
    category = "reconnaissance"
    if any(g in rule_groups for g in ['brute_force', 'authentication_failed', 'attack.t1110']):
        category = "brute_force"
    elif any(g in rule_groups for g in ['exfiltration', 'pci_dss_10.2.7']):
        category = "data_exfiltration"
    elif any(g in rule_groups for g in ['privilege_escalation', 'sudo']):
        category = "privilege_escalation"

    # Construct CyberSentinel feature payload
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
        "prev_alerts_24h": 0, 
        "user_name": data.get('dstuser', 'unknown'),
        "country": "UNKNOWN"
    }

    # Send to CyberSentinel for AI testing/prediction
    try:
        requests.post(CYBERSENTINEL_URL, json=payload, timeout=5)
    except Exception as e:
        with open('/var/ossec/logs/integrations.log', 'a') as log:
            log.write(f"CyberSentinel Integration Error: {str(e)}\n")

if __name__ == "__main__":
    main()
```

Set correct permissions on the Wazuh Manager:
```bash
chmod 750 /var/ossec/integrations/custom-cybersentinel.py
chown root:wazuh /var/ossec/integrations/custom-cybersentinel.py
```

### 3. Configure Wazuh to Use the Integration
On the Wazuh Manager, edit `/var/ossec/etc/ossec.conf` and add the following block inside the `<ossec_config>` section:

```xml
<integration>
  <name>custom-cybersentinel.py</name>
  <hook_url>http://<YOUR_IP_HERE>:5001/api/predict</hook_url>
  <level>5</level> <!-- Send alerts level 5 and above -->
  <alert_format>json</alert_format>
</integration>
```

### 4. Restart Wazuh Manager
```bash
systemctl restart wazuh-manager
```

### 5. Summary of Workflow
1. **Detection**: Wazuh (friend's PC) detects an event (like a script or unauthorized access).
2. **Alert Forwarding**: Wazuh triggers the custom script.
3. **AI Analysis**: The script sends the alert to your **CyberSentinel AI Engine**.
4. **Live Visualization**: Your platform predicts the threat level and automatically displays it in your **Forensic Timeline** and **Dashboard** in real-time.
