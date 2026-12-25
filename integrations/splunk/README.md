# Janus Security for Splunk

A Splunk app for the events Janus streams over the HTTP Event Collector (HEC): sign-ins, the audit trail,
service account and AI agent tokens, Rampart's privileged-access activity, Janus's own detections, and
incident updates. Every event is OCSF-shaped JSON; this app maps the fields to Splunk's Common Information
Model (CIM), so Splunk Enterprise Security's data models pick them up too.

| Sourcetype | What | OCSF class | CIM data model |
|---|---|---|---|
| `janus:authentication` | Every sign-in attempt, with Conditional Access results and risk | Authentication (3002) | Authentication |
| `janus:workload` | Tokens issued to or refused for service accounts and AI agents | Authentication (3002) | Authentication |
| `janus:audit` | Every change: people, access, policies, settings | Account Change (3001), User Access Management (3005), Group Management (3006), API Activity (6003) | Change |
| `rampart:audit` | Checkouts, approvals, password reveals, rotations in Rampart | API Activity (6003) | Change |
| `janus:finding` | Janus detections, with MITRE ATT&CK technique and evidence | Detection Finding (2004) | Alerts |
| `janus:incident` | Incident created, updated, contained, resolved | Incident Finding (2005) | |

## Install

1. Copy `janus_security` to `$SPLUNK_HOME/etc/apps/` (or package it: `tar czf janus_security.tgz janus_security`
   and install it from Apps > Manage Apps), then restart Splunk. It creates the `identity` index.
2. Settings > Data inputs > HTTP Event Collector > New Token. Allow the `identity` index. Copy the token.
3. In Janus: Security operations > SIEM and signals > Splunk. URL `https://your-splunk:8088`, the token, index `identity`.
   Press Send test, then search `index=identity sourcetype=janus:*`.

For a local try-out, `docker-compose.splunk.yml` in the repository root runs Splunk with this app and a demo token.

## What's in it

- **Identity threat overview** dashboard: failed sign-ins, detections by MITRE ATT&CK technique, open
  incidents, top failing addresses, Rampart activity.
- **Correlation searches** (scheduled, off until you enable alert actions):
  - High or critical identity threat (from Janus's detections)
  - Password spraying across the estate (slower and wider than Janus's own rule)
  - Privileged password revealed after a high-risk sign-in (Janus + Rampart)
  - AI agent or service account refused many tokens
  - Administrator role granted
- The `janus_index` macro: change it if you send to another index.

## Useful searches

```
index=identity sourcetype=janus:authentication action=failure
| stats dc(user) AS accounts count BY src | where accounts > 5

index=identity sourcetype=janus:finding
| stats count BY mitre_tactic mitre_technique_id rule_name

index=identity sourcetype=janus:workload user_type=AI_AGENT
| timechart count BY action

index=identity sourcetype=rampart:audit action="secret.revealed"
| table _time user object safe
```
