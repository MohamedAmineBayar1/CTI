# CyberSentinel n8n Integration Guide

This guide explains how to connect your Wazuh/MISP/VirusTotal workflow in **n8n** to the CyberSentinel AI Engine.

Since you've moved to a mature Cyber Threat Intelligence (CTI) pipeline, the AI engine should **not** receive raw logs from Wazuh. Instead, n8n handles the collection and enrichment, and then passes the context-rich IOCs to CyberSentinel for intelligent threat scoring.

---

## The Workflow Architecture

Your pipeline should follow this exact CTI progression:

1. **Collection**: n8n intercepts a Webhook or pulls alerts directly from the Wazuh Manager (e.g. Brute Force or Data Exfiltration).
2. **Enrichment**: n8n queries external Threat Intelligence feeds like **VirusTotal**, **MISP**, or **AlienVault OTX** to get reputation scores on the `src_ip` or file hashes.
3. **Correlation**: n8n aggregates the data into a single JSON object.
4. **Scoring (CyberSentinel)**: n8n sends the enriched IOCs to CyberSentinel's `/api/predict` endpoint.
5. **Action/Diffusion**: CyberSentinel scores the threat (0-100) and displays it on the React Forensic Dashboard, while n8n can take further actions like adding an IP to a firewall blocklist.

---

## n8n HTTP Request Node Configuration

Add an **HTTP Request** node at the very end of your n8n workflow, right after your enrichment nodes. 

### Node Settings
- **Method**: `POST`
- **URL**: `http://localhost:5001/api/predict`
  *(If n8n is running in Docker and CyberSentinel is on your host machine, use `http://host.docker.internal:5001/api/predict`)*
- **Authentication**: `None`
- **Send Body**: `ON`
- **Body Content Type**: `JSON`
- **Specify Body**: `Using JSON`

### Body JSON Mapping

Map the variables from your previous nodes. In the JSON Body text area, use n8n expressions `{{$json...}}` to format the payload:

```json
{
    "rule_id": {{$json.rule.id}},
    "rule_level": {{$json.rule.level}},
    "rule_group": "{{$json.rule.groups[0]}}",
    "src_ip": "{{$json.data.srcip}}",
    "dst_ip": "{{$json.data.dstip}}",
    "agent_name": "{{$json.agent.name}}",
    "country": "{{$json.GeoLocation.country_name}}",
    "failed_attempts": {{$json.data.failed_attempts || 0}},
    "bytes_sent": {{$json.data.bytes_sent || 0}},
    "user_name": "{{$json.data.srcuser || 'unknown'}}",
    "process_name": "{{$json.data.process || 'unknown'}}"
}
```

### Response

When the HTTP Node executes, CyberSentinel will return a JSON response containing the calculated `threat_score`, `priority`, and recommended SOC actions. For example:

```json
{
  "predicted_label": 2,
  "threat_score": 92,
  "confidence_pct": 79.01,
  "priority": "CRITICAL",
  "verdict": "MALICIOUS",
  "recommended_action": "Isolate endpoint; Capture network traffic; Notify CISO"
}
```

This alert is now automatically available in your CyberSentinel Forensics Timeline!
