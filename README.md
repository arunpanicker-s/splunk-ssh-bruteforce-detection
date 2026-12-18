# splunk-ssh-bruteforce-detection
SOC home lab project: SSH brute-force detection and investigation using Splunk, Ubuntu and Kali Linux.
# SSH Brute-Force Detection and Investigation Using Splunk

## Project Overview

This project demonstrates a practical SOC Analyst investigation workflow using Splunk Enterprise, Ubuntu Linux and Kali Linux.

A controlled SSH password-guessing simulation was performed against an Ubuntu SSH server. Authentication logs were collected and forwarded to Splunk for monitoring, detection and investigation.

## Objectives

- Generate controlled SSH authentication failures.
- Collect Linux authentication logs.
- Forward logs to Splunk Enterprise.
- Develop SPL queries to detect repeated failed logins.
- Identify suspicious source IP addresses.
- Investigate authentication events.
- Map observed activity to MITRE ATT&CK.
- Prepare a SOC incident investigation report.

## Lab Architecture

Kali Linux (Testing Machine)  
↓  
Ubuntu Linux (SSH Server)  
↓  
Splunk Universal Forwarder  
↓  
Splunk Enterprise (SIEM)  
↓  
Detection, Investigation and Reporting

## Tools Used

| Tool | Purpose |
|---|---|
| Kali Linux | Controlled security testing |
| Ubuntu Linux | SSH server and authentication logs |
| Splunk Universal Forwarder | Log forwarding |
| Splunk Enterprise | SIEM monitoring and investigation |
| SPL | Security event analysis |
| MITRE ATT&CK | Attack behaviour mapping |

## Detection Use Case: SSH Brute Force

**Log source:** `/var/log/auth.log`

**Splunk index:** `linux`

**Sourcetype:** `linux_secure`

### SPL Query 1 – Identify Failed SSH Logins

```spl
index=linux sourcetype=linux_secure "Failed password"
```

### SPL Query 2 – Identify Source IP Addresses

```spl
index=linux sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| stats count by src_ip
| sort -count
```

### SPL Query 3 – Detect Repeated Failures

```spl
index=linux sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| bin _time span=5m
| stats count by _time src_ip
| where count >= 5
```

## Investigation Findings

The lab logs showed:

- Source IP: `10.0.2.15`
- Destination IP: `10.0.2.4`
- Destination port: `22`
- Target username: `123456`
- Authentication failures: Observed
- SSH maximum authentication attempts exceeded: Observed
- Connection drops following failed authentication: Observed

The activity was generated as part of a controlled lab simulation.

## MITRE ATT&CK Mapping

- Tactic: Credential Access
- Technique: T1110 – Brute Force
- Possible sub-technique: T1110.001 – Password Guessing, subject to confirmation from the test procedure.

Reference: https://attack.mitre.org/techniques/T1110/

## Incident Investigation

The authentication logs were analysed to identify the source IP, targeted username and repeated authentication failures.

Further investigation includes checking for successful SSH authentication, reviewing the event timeline and determining whether the activity resulted in unauthorised access.

See `reports/incident-investigation-report.pdf` for the investigation report.

## Screenshots

Add your actual lab screenshots in the `screenshots/` directory and display them here.

## Skills Demonstrated

- SIEM monitoring using Splunk
- Linux authentication log analysis
- SPL query development
- SSH authentication investigation
- Source IP identification
- Security event correlation
- MITRE ATT&CK mapping
- Incident investigation and documentation

## Disclaimer

This project was performed in a controlled virtual lab environment for educational and cybersecurity training purposes. Testing was limited to systems under my control.
