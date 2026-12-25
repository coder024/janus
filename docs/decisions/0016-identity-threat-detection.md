# 0016. Identity threat detection: rules in SQL, one incident per subject, risk fed back into sign-in

**Status:** accepted

## Context
Janus already records every sign-in, every change and every workload token. Security teams want those
records watched: password spraying, a correct password after a run of failures, MFA fatigue, impossible
travel, agents probing for permissions, privileged passwords used by someone under investigation. They
also want to act on what's found without leaving the identity provider, and they need the answer to
change access straight away, not at the next quarterly review.

## Decision
- **Detections are SQL over the existing tables**, run every 30 seconds by a scheduler. Each rule returns
  "hits" (a subject, a summary, evidence). No streaming platform, no machine learning: every alert can be
  explained from rows an auditor can read. Thresholds, windows, severity and automatic responses live in
  the `detection_rules` table and are editable in the console (and audited).
- **A rule alerts at most once per subject per window**, so rescanning the same events never repeats an alert.
- **Alerts join the open incident for the same subject** (a person, a workload, an IP address, or an account
  that isn't a Janus identity). A partial unique index allows one open incident per subject. Severity is the
  highest of its alerts. Each incident has a timeline, an owner and an acknowledgement target by severity.
- **Response actions reuse existing, tested code**: sign out everywhere (session version + token deletion),
  suspend (lifecycle), workload kill switch. Blocking an IP is new: a `blocked_ips` table checked before the
  password at sign-in and at the token endpoint. Automatic responses are pre-checked (never the last
  administrator, never a trusted network) so a refused action doesn't roll back the alert.
- **Open incidents raise the person's sign-in risk** (high or critical incidents make it HIGH, medium ones
  MEDIUM), and Conditional Access evaluates risk at every app sign-in. Resolving the incident lowers it.
- Every alert carries a **MITRE ATT&CK** technique, so analysts and SIEMs speak the same language.

## Consequences
- Detection latency is up to the scan interval (30 s by default), which is fine for identity attacks measured
  in minutes; the per-attempt lockout and risk checks at sign-in still act immediately.
- Queries are bounded by time windows and use the existing `(at)`, `(ip, at)` and `(identity_id, at)` indexes.
- Impossible travel needs a trusted country header from the proxy; without one, that rule stays quiet rather
  than guessing from IP ranges.
- Behavioural baselines (a person's usual hours and devices) would catch more; they're on the roadmap and fit
  the same hit → incident → response pipeline.
