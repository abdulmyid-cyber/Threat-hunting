
🧠 Threat Hunting Methodology: F5 Security Incident (K000154696)

Sigma Rule-Based Detection Framework with Low False Positive Optimization



1. Objective

To proactively hunt for potential compromise related to the recent **F5 security incident (K000154696) by leveraging behavioral detection using Sigma rules, cross-log correlation, and noise-reduction techniques.
The goal is to identify unauthorized management access, configuration exfiltration, or post-exploitation behavior while minimizing false positives.



2. Threat Hunting Hypothesis

> “An attacker may have exploited F5 management APIs or internal development systems to exfiltrate configurations or deploy malicious payloads.

Key assumptions:

* Attackers could target F5 **iControl REST** or `/mgmt` interfaces.
* Unusual configuration downloads or backups could indicate data exfiltration.
* Webshells or encoded payloads could be uploaded to compromise the system.
* Compromise may extend from on-prem to cloud-based F5 systems or dev environments.


3. Hunting Scope

| Layer               | Focus Area                             | Key Indicators                                              |
| ------------------- | -------------------------------------- | ----------------------------------------------------------- |
| Network         | Unusual outbound connections           | High-volume or rare destinations after mgmt access          |
| Application/API** | F5 iControl REST and `/mgmt` interface | Unauthorized IPs, HTTP POSTs, backup downloads              |
| System/Process**  | CLI misuse (`tmsh`, `tmm`, `bash`)     | Commands executed outside maintenance windows               |
| File System**     | Config or archive access               | `.ucs`, `.tar`, `.zip`, `.conf`, `.tgz` files read/exported |
| User Behavior**   | Privilege escalation                   | Logins from new geos, new user-agents, odd hours            |



4. Data Sources

| Source                     | Log Type                         | Key Fields to Collect                                  |
| -------------------------- | -------------------------------- | ------------------------------------------------------ |
| **BIG-IP / F5 logs**       | `/var/log/ltm`, `/var/log/audit` | URI, method, username, status, src_ip                  |
| **HTTP Access Logs**       | API and mgmt endpoints           | `request_uri`, `response_size`, `user_agent`, `src_ip` |
| **System / EDR**           | Process execution logs           | `process_name`, `cmdline`, `parent_process`            |
| **Network / Proxy / Zeek** | Outbound connections             | `dst_ip`, `bytes_sent`, `url`, `protocol`              |
| **Backup systems**         | Scheduled config exports         | Job timestamps for baseline                            |



5. Sigma Detection Rules

🧩Rule 1: Unauthorized iControl REST Access

Detects access to F5 management APIs from non-management networks.

```yaml
title: Suspicious F5 iControl REST Access from Non-Management IP
id: f5-icontrol-rest-access-2025
description: Detects HTTP access to /mgmt or /mgmt/tm endpoints from unauthorized IPs.
status: experimental
logsource:
  product: webproxy
  service: http
detection:
  selection:
    url|contains:
      - '/mgmt'
      - '/mgmt/tm'
    http.method|in:
      - POST
      - PUT
      - DELETE
  filter:
    src_ip:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
  condition: selection and not filter
level: high
falsepositives:
  - Legitimate automation from whitelisted orchestrators.
```

---

🧩 Rule 2: Config or Backup File Download

Detects potentially unauthorized configuration or archive downloads.

```yaml
title: Potential F5 Config or Backup File Download
id: f5-config-download-2025
description: Detects large HTTP responses containing F5 config, backup, or UCS file names.
status: experimental
logsource:
  product: webproxy
  service: http
detection:
  selection:
    url|contains:
      - 'backup'
      - 'config'
      - '.ucs'
      - '.tar'
      - '.zip'
      - '.tgz'
    response_size|gte: 50000
  condition: selection
level: high
falsepositives:
  - Scheduled backups or authorized maintenance jobs.
```

---

### 🧩 Rule 3: Suspicious POST Payload (Encoded Exfil/Webshell Upload)

```yaml
title: Encoded or Base64 Payload in HTTP POST to F5 Management API
id: f5-base64-upload-2025
description: Detects long base64 strings in HTTP POST body to management or shared endpoints.
status: experimental
logsource:
  product: webproxy
  service: http
detection:
  selection:
    http.method: POST
    url|contains:
      - '/mgmt'
      - '/shared'
    http.request.body|contains_regexp: '[A-Za-z0-9+/]{200,}={0,2}'
  condition: selection
level: medium
falsepositives:
  - Legitimate encoded payloads (token exchanges, APIs).
```

---

 🧩 Rule 4: CLI or TMSH Activity Outside Maintenance Windows

Detects manual tampering or off-hour administrative actions.

```yaml
title: Suspicious TMSH or CLI Activity Outside Allowed Hours
id: f5-tmsh-anomaly-2025
description: Detects tmsh or tmm process executions outside scheduled admin periods.
status: experimental
logsource:
  product: linux
  service: sysmon
detection:
  selection:
    process_name|contains:
      - 'tmsh'
      - 'tmm'
  timeframe: outside_business_hours
condition: selection
level: medium
falsepositives:
  - Emergency maintenance. Verify against change management logs.
```



 6. Correlation Rule (High Fidelity)

> Condition: Config download (Rule 2) + External data transfer (Netflow bytes_sent > 100000) within 60 minutes.
> → Priority: Critical (High-Confidence Exfiltration Attempt)

This multi-signal correlation drastically reduces false positives and isolates real exfil scenarios.



7. Tuning for Low False Positives

| Technique                    | Purpose                     | Implementation                                      |
| ---------------------------- | --------------------------- | --------------------------------------------------- |
| **Whitelisting**             | Remove known automation     | Add CI/CD, backup, and monitoring IPs               |
| **Baselining**               | Learn normal API traffic    | Compare by hour/day, set deviation thresholds (x5)  |
| **Response Size Filter**     | Filter small downloads      | Ignore events < 50 KB                               |
| **Multi-Signal Correlation** | Require multiple indicators | Combine HTTP + Syslog + Egress logs                 |
| **Score-based Alerts**       | Rank by severity            | Assign weights to rules and trigger above threshold |
| **Adaptive Thresholds**      | Adjust over time            | Tune response size, timing, and repetition counts   |



8. Investigation Playbook

| Step                   | Action                                                | Purpose                         |
| ---------------------- | ----------------------------------------------------- | ------------------------------- |
| **1. Alert Triage**    | Review source IP, URI, method, size, and time         | Identify abnormal API usage     |
| **2. Correlation**     | Check concurrent outbound traffic and system commands | Validate multi-signal detection |
| **3. Containment**     | Block source IP, disable API token, isolate interface | Prevent further compromise      |
| **4. Forensics**       | Collect logs, tmsh history, `/var/log/ltm`            | Preserve evidence               |
| **5. Recovery**        | Patch F5 device, rotate credentials                   | Prevent re-entry                |
| **6. Lessons Learned** | Refine detection, add new IOCs                        | Continuous improvement          |

---

9. Key Takeaways

* Combine **behavioral Sigma rules** with **cross-layer correlation** for robust detection.
* Focus on **precision**, not volume — every detection should mean “investigate now.”
* Periodic **rule tuning and baseline analysis** keep noise low and accuracy high.
* Integrate hunting insights back into **continuous detection engineering** cycles.

---

10. Summary

The F5 incident demonstrates that attackers increasingly target management APIs and configuration files to gain persistence and exfiltrate sensitive data.
By using Sigma rules, multi-source correlation, and low false positive tuning, threat hunters can detect these behaviors early — before significant damage occurs.

This approach ensures:

* High-confidence detections
* Faster incident triage
* Stronger defensive posture
* Continuous feedback to SIEM and SOAR systems

-

🛡️ Developed as part of a proactive detection engineering framework to strengthen enterprise resilience against emerging F5-related and similar infrastructure attacks.

#ThreatHunting #F5 #SigmaRules #CyberDefense #DetectionEngineering #SOC #BlueTeam #IncidentResponse #ThreatIntelligence

