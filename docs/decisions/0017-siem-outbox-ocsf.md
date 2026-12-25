# 0017. SIEM export from a transactional outbox, in OCSF

**Status:** accepted

## Context
A SOC correlates identity events with everything else in its SIEM (Splunk, Sentinel, Elastic). Sending
events from application code after the fact loses them when the process stops between writing and sending,
and every SIEM has its own preferred shape.

## Decision
- **Database triggers** on the event tables (sign-ins, audit, workload tokens, external events, alerts, incident
  updates) insert a reference into `siem_outbox` for every enabled destination, in the same transaction as the
  event. An event can't be committed without being queued.
- A worker sends due rows in id order, 200 at a time, locking them with `FOR UPDATE SKIP LOCKED` so several
  instances can run it. Rows are deleted only after a 2xx; failures back off up to 5 minutes and are retried
  for as long as it takes. Delivery is at least once; each event has a stable `metadata.uid` for de-duplication.
- Events are shaped after **OCSF** (Authentication 3002, Account Change 3001, User Access Management 3005,
  Group Management 3006, API Activity 6003, Detection Finding 2004, Incident Finding 2005). Janus-specific
  fields go in `unmapped`.
- **Splunk** gets the HTTP Event Collector format with one sourcetype per kind of event; a Splunk app maps the
  fields to the Common Information Model. **Webhooks** get a JSON array signed with HMAC-SHA256 over
  `timestamp.body`, so receivers can reject forgeries and replays.
- Destination tokens and secrets are encrypted at rest with the same key as other secrets; https is required
  except to localhost.

## Consequences
- A destination that is down accumulates a backlog in Postgres, visible in the console. Deleting a destination
  drops its backlog (the console warns).
- Only events after a destination is created are sent; history can be exported from the database if needed.
- The OCSF mapping is "shaped after", not certified: it covers the attributes a SIEM needs to search and correlate.
