# 0013. Send email after the transaction commits, and keep no bodies

## Decision
Emails are queued with a transaction synchronisation and sent only after the change that caused them is
committed, so a rolled-back joiner never gets an activation link. Each attempt is recorded in `email_log`
(recipient, template, subject, result, SMTP error) without the body, because bodies contain one-time
links. SMTP is plain Jakarta Mail, so any provider works.

When email is set up, administrators no longer see activation links Janus emailed: the link only goes
to the person. Password reset answers the same way whether or not the address has an account, and sends
at most 3 links an hour.

## Consequences
- A slow SMTP server delays the request that caused the email. If that becomes a problem, the
  provisioning queue (ADR 0007) is the model for an outbox.
- `JANUS_SMTP_HOST=log` writes emails to the server log for demos; production mode refuses it.
