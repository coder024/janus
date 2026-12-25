# 0007. Provisioning syncs current state from a database queue

## Context
Downstream apps are slow, rate-limited or down. Pushing each change inline would make granting access
fail when an app is unavailable, and replaying a list of changes risks applying them out of order.

## Decision
Changes enqueue a job per (app, person). A worker claims due jobs with `FOR UPDATE SKIP LOCKED` and a
two-minute lease, so many instances can run it. A job always sends the person's current state (active or
not, current roles), so duplicates and retries are harmless. Network errors, 429 and 5xx retry with
exponential backoff; other 4xx fail at once with the app's message. An existing account with the same
userName is adopted rather than duplicated.

## Consequences
- Granting access never fails because an app is down; the console shows what's pending or failed.
- Janus stores the app's id for each account (`app_accounts`) so updates and deactivation go to the
  right one.
