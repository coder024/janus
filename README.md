# Janus

**Identity for people and for AI agents: single sign-on (OIDC and SAML), passkeys, MFA, Zero Trust Conditional Access, joiner/mover/leaver automation, access governance, least-privilege governance of non-human identities, and identity threat detection and response with a Splunk feed, in one service.**

[![CI](https://github.com/coder024/janus/actions/workflows/ci.yml/badge.svg)](https://github.com/coder024/janus/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-blue) ![Spring Boot 4.2](https://img.shields.io/badge/Spring%20Boot-4.2-green) ![OpenID Connect](https://img.shields.io/badge/OpenID-Connect-orange) ![SAML 2.0](https://img.shields.io/badge/SAML-2.0-orange) ![Passkeys](https://img.shields.io/badge/Passkeys-WebAuthn-green) ![SCIM 2.0](https://img.shields.io/badge/SCIM-2.0-blue)

Janus decides who can get into your company's applications, keeps that right as people join, move
and leave, and proves it to auditors. It is an OpenID Connect and SAML 2.0 identity provider (the job Okta
or Microsoft Entra ID do) with identity governance built in (the job SailPoint does): birthright access,
access requests with approvals, access reviews and separation of duties. People sign in with a password,
a passkey, or their Microsoft or Google work account, and every way in gets the same checks.

It governs non-human identities the same way. Every AI agent, service account and integration has a
person accountable for it, a stated purpose, an end date and only the API scopes it was granted, each
with a reason. Agents can act for a signed-in person (OAuth token exchange) and then get only what both
they and that person may do; every token they ask for is recorded; one click suspends an agent and
revokes its tokens. Live compliance checks map all of this to SOC 2, ISO 27001 and AI governance
frameworks.

And it watches what happens after sign-in. Thirteen detections mapped to MITRE ATT&CK (password spraying,
impossible travel, MFA fatigue, agents probing for permissions, a privileged password revealed by someone
under investigation) open incidents that analysts triage and contain: sign the person out everywhere,
suspend them, block the IP address, or stop the agent. An open incident raises the person's risk, which
Conditional Access re-checks at every sign-in (Zero Trust), and connected apps such as
[Rampart](https://github.com/coder024/rampart) hear about it within seconds through OpenID Shared Signals.
Every event streams to Splunk or any SIEM in OCSF format.

*Janus is the Roman god of gates and doorways, who faces two ways at once: towards people and towards machines.*

![Overview: sign-in activity and what needs attention](docs/screenshots/overview.png)

**Contents:** [What it does](#what-it-does) · [Quick start](#quick-start) · [Try the demo](#try-the-demo) ·
[Connect an application](#connect-an-application) · [AI agents and service accounts](#ai-agents-and-service-accounts) · [Security operations](#security-operations-threat-detection-siem-and-zero-trust) · [Run with Rampart](#run-janus-and-rampart-together) · [Sign-in methods](#sign-in-methods) · [Email](#email) · [Connect your HR system or Entra ID](#connect-your-hr-system-or-microsoft-entra-id) ·
[Configuration](#configuration) · [Running in production](#running-in-production) · [Publish on GitHub and Render](#publish-on-github-and-deploy-on-render) · [Operations](#operations) ·
[Development](#development) · [Architecture](#architecture)

New to the vocabulary (IGA, PAM, ITDR, SIEM, CAEP, OCSF…)? [docs/concepts.md](docs/concepts.md) explains each term and where Janus does it.

---

## What it does

| Area | What you get |
|---|---|
| **Single sign-on** | OpenID Connect and OAuth 2.1: authorization code with PKCE for every client, rotating refresh tokens, introspection, revocation, discovery, JWKS. Tokens carry `roles` (the person's access in *that* app only), `groups`, `amr` and `auth_time` |
| **SAML 2.0** | Identity provider for apps that only speak SAML: metadata, SP- and IdP-initiated sign-in, HTTP-Redirect and HTTP-POST bindings, signed response and assertion (RSA-SHA256), email or persistent NameID, attributes including the app's `roles`, and an MFA authentication context when MFA was used |
| **Passkeys** | WebAuthn sign-in with Touch ID, Windows Hello, a phone or a security key, with no password. A passkey counts as MFA. Cloned keys are caught by the signature counter |
| **Sign in with Microsoft or Google** | Upstream OpenID Connect federation with Entra ID (one tenant), Google Workspace or any OIDC provider. The account must already exist in Janus; the provider's MFA can count as MFA here |
| **MFA** | Passkeys, or authenticator apps (TOTP, RFC 6238) with enrolment at first sign-in, one-time use of every code and admin reset |
| **Email** | Activation links for joiners, self-service password reset, approval requests, decisions and review assignments, over any SMTP service. Delivery is logged without the message body |
| **Conditional Access** | Policies on group, console role, employee type, application, network location and sign-in risk, leading to *block* or *require MFA*. Checked on **every** app sign-in, including single sign-on, with step-up. Report-only mode, a What-If tool, and a guard against policies that would lock everyone out |
| **Sign-in risk** | Password guessing, password spraying from one IP across accounts, first sign-in from a new IP, and any open security incident about the person. Deterministic and explained in the log |
| **Threat detection (ITDR)** | 13 detections every 30 seconds over sign-ins, access changes, workload tokens and Rampart's vault activity, each mapped to a MITRE ATT&CK technique, with editable thresholds and automatic responses |
| **Incidents and response** | Alerts grouped per person, workload, IP or account, with severity, owner, timeline and acknowledgement targets. Sign out everywhere, suspend, block an IP at sign-in and the token endpoint, or kill-switch an agent. Mean time to acknowledge and resolve |
| **SIEM export** | Splunk HTTP Event Collector or HMAC-signed webhooks, OCSF-shaped, at-least-once from a transactional outbox. A Splunk app with CIM mappings, a dashboard and correlation searches |
| **Shared Signals** | OpenID CAEP and RISC Security Event Tokens pushed to connected apps when sessions end, accounts are disabled or risk changes. Security events from other systems come in through a workload-authenticated API |
| **Lifecycle** | Joiner, mover and leaver from an HR export (preview, then apply) or from SCIM. Start and end dates, emailed activation links. Leavers lose every session, token and grant at once, and their pending approvals move to their manager |
| **Birthright access** | Rules on department, title, location or employment type give each role its access on day one, and remove it when someone moves |
| **Access requests** | Self-service or for a direct report, with a reason and optional end date. Approval by the manager, then the app owner. No self-approval. Time-limited access is removed automatically |
| **Separation of duties** | Pairs of entitlements nobody may hold together: refuse the request, or warn the approvers. Violations are reported |
| **Access reviews** | Campaigns for managers or app owners. Each item has a recommendation with its reasons (unused for 90 days, person inactive, conflicts with a policy). Decisions take effect immediately; unreviewed access is removed when the review closes |
| **Provisioning** | Outbound SCIM 2.0 to applications (create, update roles, deactivate) through a retrying queue. Inbound SCIM 2.0 so Microsoft Entra ID, Okta or an HR system can provision people and groups into Janus |
| **Non-human identities** | AI agents, service accounts and integrations with an owner and backup owner, purpose, environment, model and runtime, and an end date (90 days for agents, a year for services) that the owner extends by confirming it's still needed. If the owner leaves, the backup owner or their manager takes over; with neither, it's suspended |
| **Least privilege for agents** | Applications define API scopes ("tools") with a risk level. Workloads hold only granted scopes, each with a reason; high-risk scopes always end within 90 days. Tokens are short-lived (5 minutes for agents) and name their audience |
| **Agents acting for people** | OAuth 2.0 Token Exchange (RFC 8693): an agent swaps the signed-in person's token for one with `sub` = the person and `act` = the agent, carrying only scopes the agent holds **and** the person is entitled to. Otherwise refused, and the refusal is logged |
| **Kill switch and findings** | Suspend an agent and its tokens are revoked at once; owners can stop their own. Findings flag unused scopes, idle workloads, secrets older than 90 days, overdue owner confirmations, owners who left, and agents holding high-risk scopes with no person behind each use |
| **Compliance** | Live control checks for SOC 2 (CC6.1, CC6.2, CC6.3, CC7.2), ISO/IEC 27001:2022 (A.5.16, A.5.17, A.5.18, A.8.2) and AI governance (owner, human oversight, traceability), with a CSV evidence export of every non-human identity, owner, scope and reason |
| **Audit** | Every sign-in with the policies that decided it; every change with who, what and when. The audit trail is append-only, enforced by the database |
| **Console** | An admin console (overview, people, applications, lifecycle, policies, governance, logs, settings, and security operations: threat overview, incidents, detections, SIEM and signals) with search across people, apps and pages (Ctrl K), a read-only auditor role, and a *My Access* portal: app launcher, requests, approvals, reviews, team, security. Works on phones |

| Requests, approvals and reviews | Conditional Access What-If |
|---|---|
| ![An approval waiting for a manager](docs/screenshots/approvals.png) | ![What-If shows which policy applies and why](docs/screenshots/whatif.png) |
| ![Access review with recommendations](docs/screenshots/reviews.png) | ![HR import preview: joiners, movers, leavers](docs/screenshots/hr-preview.png) |

| AI agents and service accounts | Least-privilege findings |
|---|---|
| ![Inventory of AI agents, service accounts and integrations with owners and scopes](docs/screenshots/workloads.png) | ![Unused scopes, old secrets and agents acting alone](docs/screenshots/least-privilege.png) |
| ![Tokens issued to an agent for each person, and refused when the person isn't allowed](docs/screenshots/agent-activity.png) | ![Live SOC 2, ISO 27001 and AI governance checks](docs/screenshots/compliance.png) |

| Security operations | Incident with evidence and response |
|---|---|
| ![Threat overview: open incidents, response times, alerts by hour, people at risk](docs/screenshots/threat-overview.png) | ![A critical incident linking failed MFA to a password revealed in Rampart](docs/screenshots/incident-critical.png) |

| Sign-in: password, passkey, Microsoft or Google | What a SAML app receives (the built-in SAML Playground) |
|---|---|
| ![Sign-in page with a passkey option](docs/screenshots/sign-in.png) | ![A verified SAML assertion with attributes](docs/screenshots/saml-playground.png) |
| ![Sign-in methods: upstream providers and the SAML certificate](docs/screenshots/sign-in-methods.png) | ![Email delivery log](docs/screenshots/email-log.png) |

---

## Quick start

**You need:** Docker, or Java 21 + Node 20 + Postgres 14 or later.

### With Docker

```bash
git clone https://github.com/coder024/janus.git && cd janus
docker compose up --build
```

Open http://localhost:8080. This starts with the **demo company** (below).

### Without Docker

```bash
createuser -P janus            # password: janus
createdb -O janus janus
cd web && npm ci && npm run build && cd ..
JANUS_DEMO_SEED=true ./mvnw spring-boot:run
```

Without the demo, set `JANUS_ADMIN_USERNAME` and `JANUS_ADMIN_PASSWORD` to create the first
administrator. A new installation comes with two policies already on: *Require MFA for administrators*
and *Block high-risk sign-ins*, which doesn't apply to the *Break-glass accounts* group. The first
administrator is added to that group.

---

## Try the demo

`JANUS_DEMO_SEED=true` fills an empty database with **TutorHub**, a 20-person tutoring company:
departments and managers, applications (including [Kosh](https://github.com/coder024/kosh) and
[Munim](https://github.com/coder024/munim)), birthright rules, Conditional Access and separation-of-duties
policies, two weeks of sign-ins with a blocked password-spraying attack, open requests and two access
reviews. Every person's password is `janus-demo-2026` (`JANUS_DEMO_PASSWORD`).

| Sign in as | To see |
|---|---|
| `kavya@tutorhub.example` | **Administrator.** The MFA policy asks her to set up an authenticator first (scan the QR code with any authenticator app). Then everything under Administration |
| `zoya@tutorhub.example` | A **manager** with an access request from Kabir waiting for her approval |
| `rohan@tutorhub.example` | **Kosh's owner and an auditor**: access reviews to decide, read-only administration |
| `dev@tutorhub.example` | An **engineer**: My apps, requesting access, passkeys, and both single sign-on playgrounds |
| `sana@tutorhub.example` | **Head of Support** and owner of the *Munim support agent*: confirms it's still needed, or stops it, from My apps |

Then:

- **Single sign-on (OIDC):** open http://localhost:8080/playground and click *Sign in with Janus*. It's a real OIDC client; afterwards it shows the ID token, access token and `/userinfo` it received.
- **Single sign-on (SAML):** in *My apps*, open **SAML Playground**. A small built-in service provider receives the SAML response, checks its signatures against Janus's certificate and shows the assertion.
- **Passkeys:** *Security* → *Add a passkey* (Touch ID, Windows Hello or your phone). Sign out, then *Sign in with a passkey*: no email, no password.
- **Email:** the demo writes emails to the server log instead of sending them (`JANUS_SMTP_HOST=log`). Try *Forgot your password?* on the sign-in page, then find the link with `docker compose logs janus | grep reset-password`. *Settings* → *Email* lists everything sent.
- **HR import:** *Lifecycle* → *Choose file* → [`samples/hr-export.csv`](samples/hr-export.csv). The preview shows 2 joiners, 1 mover (Support → Finance) and 1 leaver before you apply anything.
- **Policies:** *Conditional Access* → *What if*: Nikhil (a contractor) signing in to Kosh from outside the office.
- **AI agents:** *Workloads and agents*. The *Munim support agent* acts for support staff: open *Token activity* to see tokens issued for Zoya (who may refund) and refused for Kabir (who may not). *Least privilege* lists what to tighten, such as the code review agent holding `code-host:releases.create` with no person behind it.
- **Compliance:** *Compliance* shows which controls pass now, with the evidence behind each.
- **Investigations:** *Sign-ins and audit* → filter *Blocked* → open a row to see which policy blocked it.
- **Security operations:** *Threat overview* has five open incidents. #4 is critical: someone with Farhan's password failed MFA six times, then Farhan's account revealed the bank password in Rampart, so Janus signed him out everywhere. Open #6 (the code review agent probing for permissions) and suspend it. *Detections* lists every rule with its ATT&CK technique; *SIEM and signals* connects Splunk.

---

## Connect an application

1. *Applications* → *Add application*, then *Set up sign-in*. Choose **web app with a server** (gets a
   client secret) or **single-page/mobile app** (public client, PKCE only), and enter the exact redirect URIs.
2. Add **access levels** (entitlements). Their values are what the app receives in the `roles` claim,
   for example `viewer` or `refund-approver`. Choose who approves requests, and the longest grant allowed.
3. Give people access: a **birthright rule** (*Lifecycle*), a **request** they make in *My Access*,
   or *Assign access* on their profile. People without access to the app can't sign in to it.
4. Configure the app with Janus's discovery URL:

```
Issuer:     https://id.example.com
Discovery:  https://id.example.com/.well-known/openid-configuration
Scopes:     openid profile email offline_access
```

For a Spring Boot application:

```yaml
spring.security.oauth2.client:
  registration.janus:
    client-id: kosh
    client-secret: ${JANUS_CLIENT_SECRET}
    scope: openid, profile, email
  provider.janus:
    issuer-uri: https://id.example.com
```

### What the app receives

```json
{
  "sub": "38c4e0c2-580a-4881-b3f1-6d8d7d8b3304",
  "email": "dev@tutorhub.example", "name": "Dev Malhotra",
  "roles": ["developer"], "groups": ["Engineering on-call"],
  "amr": ["pwd", "otp", "mfa"], "auth_time": 1797857010,
  "department": "Engineering", "job_title": "Software Engineer"
}
```

`sub` never changes, even if someone's email does. Use it as the user key. `roles` lists only this
application's entitlements. Access tokens last 5 minutes; refresh tokens rotate on every use, and the
previous one stops working. To check a token is still valid after someone leaves, call `/oauth2/introspect`.

### Provisioning accounts into the app

If the app supports SCIM 2.0, open its page → *Provisioning*, enter its SCIM base URL and bearer token,
and turn it on. Janus creates the account when someone gets access, keeps their name, department and
`roles` up to date, and deactivates the account when their last access to the app ends. Failures and
retries are under *Settings* → *Provisioning*.

### Applications that only speak SAML

1. *Applications* → the app → *Set up SAML*.
2. Give the app Janus's metadata URL, `https://id.example.com/saml2/metadata`. Apps that can't read
   metadata need three values instead: the SSO URL (`/saml2/sso`), the entity ID (the metadata URL) and the
   signing certificate (*Settings* → *Sign-in methods* → *Download*).
3. Paste the app's metadata into Janus, or enter its entity ID and assertion consumer service (ACS) URL.
4. Choose how people are identified: email address, or a persistent id that survives an email change.

The assertion carries `email`, `displayName`, `firstName`, `lastName`, `department`, `groups` and `roles`
(this app's access levels). It's valid for 5 minutes, addressed to the app's entity ID, and only ever sent
to the ACS URL registered here, whatever the request asks for. Requests from apps that aren't registered
are refused. People without access to the app, or blocked by a policy, are stopped exactly as with OIDC.

To start from Janus instead of from the app (IdP-initiated sign-in), the app's tile in *My apps* links
to `/saml2/idp/{application id}`.

---

## AI agents and service accounts

Anything that calls your APIs without a person at the keyboard gets its own identity in Janus: an AI
agent, a service account (a build pipeline, a nightly job) or an integration (a vendor's system).

### 1. Describe what your APIs allow

*Workloads and agents* → *API scopes* → *Add scope*. A scope is `<application>:<action>`, like
`kosh:refunds.create`, with a risk level. Optionally name the entitlement a person needs for an agent to
use the scope on their behalf (here: Kosh's *Refund approver*); otherwise any access to the app will do.

### 2. Add the workload

*Add workload*: a name, what it does (reviewers and auditors read this), an owner who is accountable and
a backup owner. For an AI agent, the model and where it runs, and whether it **acts for the signed-in
person**: then choose the application people use it in. Janus shows the client secret once.

Grant only the scopes it needs, each with a reason. High-risk scopes end within 90 days.

### 3. Get tokens

For itself (client credentials):

```bash
curl -u $CLIENT_ID:$CLIENT_SECRET -d grant_type=client_credentials \
     -d scope=kosh:payments.read https://id.example.com/oauth2/token
```

For the person using it (token exchange, agents that act for people). Pass the person's access token from
the host application:

```bash
curl -u $CLIENT_ID:$CLIENT_SECRET \
     -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
     -d subject_token=$USER_ACCESS_TOKEN \
     -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
     -d scope=kosh:refunds.create https://id.example.com/oauth2/token
```

The token says who and what:

```json
{ "sub": "<the person's id>", "act": { "sub": "agent-munim-support-agent-x1y2", "kind": "AI_AGENT" },
  "scope": "kosh:refunds.create", "aud": ["kosh"], "owner": "Sana Qureshi", "exp": "<5 minutes>" }
```

It's refused when the person signed in to another application, has left, or isn't allowed the scope
themselves: an agent can never do more for someone than they could do. APIs check `aud`, `scope` and,
when they want to know an agent is acting, `act`.

### 4. Keep it tight

- **Kill switch:** *Suspend now* stops new tokens and revokes the ones it holds. Owners can stop their own
  from *My apps*; only administrators start it again.
- **Owner confirmation:** owners confirm their workloads are still needed at least every 90 days, which
  also extends the end date. Unconfirmed workloads stop at their end date.
- **Least-privilege findings:** unused scopes (30 days), idle workloads, secrets older than 90 days,
  overdue confirmations, owners who left, and agents holding high-risk scopes for themselves.
- **Evidence:** *Evidence (CSV)* exports every workload with owner, purpose, scopes, reasons and dates.

---

## Security operations: threat detection, SIEM and Zero Trust

Janus doesn't stop at deciding who gets in. It watches what happens next, the way a security operations
centre (SOC) would, and acts on it. This is what identity products call ITDR (identity threat detection
and response).

```mermaid
flowchart LR
    SignIns["Sign-ins"] --> Det
    Changes["Access changes"] --> Det
    Tokens["Agent and service tokens"] --> Det
    Rampart["Rampart<br/>(checkouts, reveals, rotations)"] -->|"POST /signals/v1/events<br/>workload token"| Det
    Det["13 detections<br/>every 30 s, MITRE ATT&CK"] --> Inc["Incidents<br/>triage, assign, resolve"]
    Inc --> Resp["Response: sign out everywhere,<br/>suspend, block IP, kill switch"]
    Inc --> Risk["Person's risk"] --> CA["Conditional Access<br/>at every sign-in"]
    Resp -->|"CAEP / RISC signals"| RampartIn["Rampart ends sessions,<br/>takes back passwords"]
    Risk -->|"risk-level-change"| RampartIn
    Det & Inc & SignIns & Changes & Tokens --> SIEM["Splunk (HEC) or<br/>signed webhook, OCSF"]
```

### Detections

Every 30 seconds Janus runs these rules over its own records and the events other systems send it. Each
alert carries the evidence that triggered it and the MITRE ATT&CK technique it maps to. Thresholds,
severity and automatic responses are editable in *Security operations* → *Detections*.

| Detection | Fires when | ATT&CK | Responds by default |
|---|---|---|---|
| Password guessing | 8 wrong passwords for one account in 10 minutes | T1110.001 | Alert |
| Password spraying | One IP fails against 5 or more accounts in 15 minutes | T1110.003 | **Blocks the IP** |
| Success after failures | A correct password right after 5 wrong ones | T1078 | **Signs the person out everywhere** |
| Repeated MFA failures | 4 wrong codes after a correct password (the password is known) | T1621 | Alert |
| Impossible travel | Two sign-ins from places too far apart for the time between them (over 900 km/h) | T1078 | **Signs the person out everywhere** |
| Disabled account sign-in | Someone tries to sign in as a leaver or a suspended person | T1078 | Alert |
| Dormant account | First sign-in in 90 days | T1078 | Alert |
| Privilege outside the process | An administrator role or high-risk access given directly, or an SoD block overridden | T1098 | Alert |
| Workload probing | An agent or service account keeps asking for scopes it doesn't hold | T1069 | Alert |
| Workload from a new IP | A workload's secret used from an address it hasn't used in 30 days | T1550.001 | Alert |
| Vault reveal out of hours | A Rampart password shown outside working hours | T1555 | Alert |
| **Vault reveal while under investigation** | Someone with an open incident reveals a privileged password in Rampart | T1555 | **Signs the person out everywhere** |
| Vault rotation failing | Rampart can't rotate a password (someone else may control the account) | T1098 | Alert |

Impossible travel needs to know where a sign-in came from. Janus doesn't ship a geolocation database: set
`JANUS_GEO_HEADER` to the country header your proxy or CDN adds (Cloudflare: `CF-IPCountry`), and only if
that proxy overwrites the header on every request.

### Incidents and response

Alerts about the same person, workload, IP address or account join one open incident. Each incident has
a severity, an owner, a timeline and an acknowledgement target (critical 15 minutes, high 1 hour, medium
4 hours, low a day). Analysts can:

- **Sign out everywhere**: ends Janus sessions and tokens, and tells connected apps to end theirs.
- **Suspend the person**: no sign-in anywhere until resumed; provisioning deactivates their app accounts.
- **Block the IP address** for 24 hours, at sign-in and at the token endpoint, before any password is checked.
  Janus refuses to block a trusted network or the analyst's own address.
- **Suspend the workload**: the kill switch for an agent or service account.
- **Resolve** with a verdict (real attack, benign, false positive) and a note.

The threat overview shows open incidents, mean time to acknowledge and resolve, alerts by hour, people at
risk and alerts by MITRE ATT&CK tactic.

### Zero Trust: access is re-checked, not granted once

An open incident raises the person's sign-in risk: high or critical incidents make every sign-in high risk,
medium ones medium. Conditional Access reads that at **every** app sign-in, so with *Block high-risk
sign-ins* on, a person under investigation can't get into anything until an analyst resolves the incident.
The same change goes to connected apps as a CAEP `risk-level-change` signal (below), so they don't wait for
the person's next sign-in either.

### Splunk and other SIEMs

*Security operations* → *SIEM and signals* → **Splunk**: paste the HTTP Event Collector URL and token.
From then on Janus sends every sign-in, audit event, workload token, Rampart event, alert and incident
update, in order, as OCSF-shaped JSON with one Splunk sourcetype per kind (`janus:authentication`,
`janus:audit`, `janus:workload`, `rampart:audit`, `janus:finding`, `janus:incident`).

- Events are queued by database triggers in the same transaction that writes them, and removed only when
  Splunk accepts them. If Splunk is down for an hour, it gets that hour's events when it's back.
- **Webhook** destinations get a JSON array signed with `X-Janus-Signature: v1=HMAC-SHA256(secret, timestamp.body)`,
  for Microsoft Sentinel, Elastic, a SOAR or your own pipeline.
- The [Splunk app](integrations/splunk) maps the fields to Splunk's Common Information Model and adds an
  *Identity threat overview* dashboard and five correlation searches, such as *privileged password revealed
  after a high-risk sign-in*.

Try it locally with Splunk in Docker (about 4 GB of memory; x86-64 image, emulated on Apple silicon):

```bash
docker compose -f docker-compose.yml -f docker-compose.splunk.yml up --build
# Splunk: http://localhost:8000  (admin / janus-splunk-demo-2026), ready after 2-4 minutes
# Janus:  SIEM and signals > Splunk: URL http://splunk:8088, token 2b6a1a9e-1c1f-4e43-9d9a-7d3e3c1f0a11, index identity
```

### Shared Signals: telling connected apps within seconds

When Janus ends someone's sessions, disables them, enables them, or changes their risk, every registered
receiver gets a signed Security Event Token (RFC 8417) pushed to its endpoint (RFC 8935), using the OpenID
CAEP and RISC event types: `session-revoked`, `risk-level-change`, `account-disabled`, `account-enabled`.
Tokens are signed with Janus's OIDC key, so receivers verify them with the JWKS they already trust.
Deliveries are queued with the change and retried.

[Rampart](https://github.com/coder024/rampart) is a receiver: it ends the person's Rampart sessions, takes
back any password they have checked out (rotating it if they saw it), and refuses new checkouts while
Janus rates them high risk.

### Events from other systems

`POST /signals/v1/events` takes batches of security events from other systems. Callers are workloads: register
the system in *Workloads and agents* (kind *integration*), grant it `janus-soc:events.write`, and it gets a
5-minute token with the client-credentials grant. The token is checked against Janus's own token store, so
suspending the workload stops its events at once. Events are idempotent on `(source, id)`.

```bash
TOKEN=$(curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d scope=janus-soc:events.write \
  https://id.example.com/oauth2/token | jq -r .access_token)
curl -s https://id.example.com/signals/v1/events -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
  "source": "firewall",
  "events": [{"id": "fw-881", "at": "2026-12-24T10:15:00Z", "type": "vpn.login", "actor": "dev@tutorhub.example", "ip": "102.88.34.17"}]
}'
```

Rampart forwards its whole audit trail this way.

## Run Janus and Rampart together

Two terminals on one machine (Postgres running locally, Java 21, Go 1.24, Node 20):

```bash
# Terminal 1: Janus with the demo company, pushing signals to Rampart and accepting its events
cd janus
createuser -P janus && createdb -O janus janus           # password: janus
(cd web && npm ci && npm run build)
JANUS_DEMO_SEED=true \
JANUS_DEMO_RAMPART_URL=http://localhost:8095 \
JANUS_DEMO_RAMPART_FORWARDER_SECRET=demo-forwarder-secret-2026 \
./mvnw spring-boot:run

# Terminal 2: Rampart, trusting Janus's signals and sending it its audit trail
cd rampart
createuser -P rampart && createdb -O rampart rampart     # password: rampart
(cd web && npm ci && npm run build)
RAMPART_DEMO_SEED=true RAMPART_DEV_LOGIN=true RAMPART_REQUIRE_MFA=false \
RAMPART_OIDC_ISSUER=http://localhost:8080 \
RAMPART_JANUS_CLIENT_ID=rampart-forwarder RAMPART_JANUS_CLIENT_SECRET=demo-forwarder-secret-2026 \
go run ./cmd/rampart
```

Within a few minutes (deliveries retry until Rampart is up), Janus's *SIEM and signals* page shows Rampart receiving signals and sending events, and
Rampart's dashboard (as Kavya) shows Farhan and Ishaan flagged by Janus. Sign in to Rampart as Farhan: his
privileged access is paused. In Janus, resolve incident #4 and Rampart lifts it within seconds.

| Threat overview | An incident: a risky sign-in, then a vault password revealed |
|---|---|
| ![Open incidents, response times, alerts by hour, people at risk, ATT&CK tactics](docs/screenshots/threat-overview.png) | ![Critical incident with evidence, timeline and response actions](docs/screenshots/incident-critical.png) |
| ![Detections with ATT&CK techniques, thresholds and automatic responses](docs/screenshots/detections.png) | ![Splunk, Shared Signals receivers, events in and blocked IPs](docs/screenshots/integrations.png) |

---

## Sign-in methods

### Passkeys

Anyone can add a passkey under *Security*. On the sign-in page, *Sign in with a passkey* asks the device
for a fingerprint, face or PIN, and signs the person in with no email or password. Because the device
verifies the person, a passkey satisfies *require MFA* policies on its own, and it's the second step when
someone signs in with a password. Passkeys only work on Janus's own domain, so a look-alike site can't
use them.

Passkeys are tied to the host name in `JANUS_ISSUER`; changing it later means everyone adds their
passkeys again. Administrators see each person's passkeys on their profile and can remove a lost one.

### Sign in with Microsoft Entra ID

1. In the Entra admin center: *App registrations* → *New registration*. Single tenant. Redirect URI
   (Web): `https://id.example.com/federation/callback`.
2. *Certificates & secrets* → *New client secret*. Copy the secret value.
3. In Janus: *Settings* → *Sign-in methods* → *Add provider* → *Microsoft Entra ID*. Enter the
   directory (tenant) ID, the application (client) ID and the secret. Optionally limit it to your email domains.

People are matched on their Entra sign-in name (`preferred_username`) from that tenant only. Janus
doesn't create accounts on first sign-in: people arrive from HR or SCIM first. With *Count the provider's
MFA as MFA here* on, an Entra sign-in that used MFA isn't asked again.

### Sign in with Google Workspace

In Google Cloud: *APIs & Services* → *Credentials* → *Create OAuth client ID* (Web application), with the
same redirect URI. In Janus, add a *Google Workspace* provider with the client ID and secret, and set
your Workspace domain under *Allowed email domains*, so personal Gmail accounts are refused. Only email
addresses Google has verified are accepted.

Any other OpenID Connect provider works the same way with its issuer URL.

---

## Email

Set `JANUS_SMTP_HOST`, `JANUS_SMTP_USERNAME`, `JANUS_SMTP_PASSWORD` and `JANUS_MAIL_FROM`
for any SMTP service (Amazon SES, SendGrid, Postmark, Microsoft 365, Google Workspace). Port 587 with
STARTTLS is the default. Then *Settings* → *Email* → *Send me a test*.

| Email | Sent when |
|---|---|
| Set up your account | Someone joins (HR import, SCIM, or added by hand), or an administrator issues a new activation link. Valid 7 days, once |
| Reset your password | Someone uses *Forgot your password?*. Valid 1 hour, once, at most 3 an hour; resetting signs them out everywhere |
| Approval waiting | A request needs this person's decision |
| Request approved or denied | The requester hears the outcome |
| Access review | A review campaign gives this person items to decide |

Emails go out after the change is saved, so a failed transaction never sends one. Without SMTP, activation
links are shown to the administrator to pass on and *Forgot your password?* isn't offered.

---

## Connect your HR system or Microsoft Entra ID

**HR export (CSV):** *Lifecycle* → *Import from HR*. Columns: `employee_id, email, first_name, last_name,
department, title, location, employee_type, manager_employee_id, status, start_date, end_date`.
`status` = `Terminated` (or a past `end_date`) makes someone a leaver. Tick *Full export* when the file
lists everyone, so people missing from it are offboarded. Each change shows in a preview before anything happens.

**Microsoft Entra ID (or Okta) over SCIM:**

1. In Janus: *Settings* → *Inbound SCIM* → *Create token*. Copy the token and the tenant URL
   (`https://id.example.com/scim/v2`).
2. In Entra: *Enterprise applications* → *New application* → *Create your own application* (non-gallery)
   → *Provisioning* → *Automatic*. Enter the tenant URL and secret token, then *Test connection*.
3. Map attributes: `userPrincipalName` → `userName`, `department`, `jobTitle`, `manager`, `employeeId`.
4. Assign the users and groups to provision, and start provisioning.

Entra's create, update, disable (`active=false` suspends) and delete (offboards) all go through the same
lifecycle as an HR import, so birthright access and deprovisioning follow. The SCIM tests use Entra-shaped
payloads, including its capitalised `Replace` operations and `"False"` sent as a string.

---

## Configuration

| Variable | Default | What it does |
|---|---|---|
| `JANUS_ENV` | `development` | `production` refuses to start with unsafe settings ([below](#running-in-production)) |
| `JANUS_ISSUER` | `http://localhost:8080` | Public URL. Appears as `iss` in every token; apps discover Janus from it |
| `JANUS_ENCRYPTION_KEY` | development value | 32 random bytes, base64 (`openssl rand -base64 32`). Encrypts TOTP secrets, signing keys, the SAML key, SCIM tokens and upstream client secrets |
| `JANUS_DB_URL`, `_USER`, `_PASSWORD` | local `janus` | Postgres 14+. Use a direct connection (Flyway migrates at startup) |
| `JANUS_DB_POOL_SIZE` | `10` | Connections per instance |
| `JANUS_SECURE_COOKIES` | `false` | `true` sends the session cookie over HTTPS only |
| `JANUS_SESSION_IDLE_TIMEOUT` | `8h` | Browser session idle timeout |
| `JANUS_ACCESS_TOKEN_TTL`, `JANUS_REFRESH_TOKEN_TTL` | `5m`, `8h` | Token lifetimes for new clients |
| `JANUS_ADMIN_USERNAME`, `_PASSWORD` | unset | Creates the first administrator if missing |
| `JANUS_JOBS_ENABLED` | `true` | Start/end dates, access expiry, review deadlines, provisioning |
| `JANUS_PROVISIONING_ENABLED` | `true` | Outbound SCIM worker |
| `JANUS_PROVISIONING_ALLOW_HTTP` | `false` | Local development only: allow `http://` SCIM targets |
| `JANUS_ORG_NAME` | `your organisation` | Shown on the sign-in page, in emails and as the passkey and authenticator account name |
| `JANUS_SMTP_HOST`, `_PORT` | unset, `587` | SMTP server for email. `log` writes emails to the server log instead (local demos only) |
| `JANUS_SMTP_USERNAME`, `_PASSWORD` | unset | SMTP credentials |
| `JANUS_SMTP_STARTTLS` | `true` | Require STARTTLS |
| `JANUS_MAIL_FROM` | `Janus <no-reply@example.com>` | Sender address; use a domain with SPF and DKIM set up |
| `JANUS_GEO_HEADER` | unset | Header your proxy or CDN sets to the caller's country (Cloudflare: `CF-IPCountry`). Turns on impossible-travel detection. Only set it if the proxy overwrites the header |
| `JANUS_TIMEZONE`, `JANUS_WORKDAY_START`, `_END` | `Asia/Kolkata`, `8`, `20` | Working hours, for out-of-hours detections |
| `JANUS_DETECTION_INTERVAL` | `30s` | How often detections run |
| `JANUS_SECURITY_ALLOW_HTTP` | `false` | Local development only: allow `http://` SIEM and Shared Signals endpoints on hosts other than localhost |
| `JANUS_DEMO_SEED`, `JANUS_DEMO_PASSWORD` | `false` | The TutorHub demo, on an empty database only |
| `JANUS_DEMO_RAMPART_URL`, `JANUS_DEMO_RAMPART_FORWARDER_SECRET` | unset | Demo only: register a local Rampart as a Shared Signals receiver, and give its event forwarder (client `rampart-forwarder`) this secret |
| `JANUS_LOG_FORMAT` | plain | `ecs` for JSON logs |

---

## Running in production

### Before you go live

Set up [email](#email) first, so joiners get their activation link and people can reset their own
password. Janus doesn't yet support SAML single logout, signed AuthnRequests, encrypted assertions or
device posture ([roadmap](#roadmap)). Check these against your requirements.

### Checklist

1. **`JANUS_ENV=production`**: refuses to start with a missing or non-base64 encryption key, a non-https
   issuer, insecure cookies, demo data, the default database password, plain-http provisioning or log-only email.
2. **Encryption key:** `openssl rand -base64 32`. Keep it in your secret manager *and* a separate backup;
   without it, MFA enrolments and signing keys can't be read.
3. **HTTPS** in front, with `X-Forwarded-*` headers (client IPs drive risk and location policies).
   Set `JANUS_ISSUER` to the public https URL. Changing it later invalidates every app's configuration
   and every passkey.
4. **Postgres** with automated backups and point-in-time recovery.
5. **First administrator:** set `JANUS_ADMIN_USERNAME`/`_PASSWORD`, sign in, enrol MFA, then remove both.
   Keep at least two people in *Break-glass accounts*, with MFA.
6. **Before turning a policy on**, run it in *report only* for a few days and check the sign-in log.
7. **SIEM:** connect Splunk (or a webhook) before go-live, so the first day's sign-ins are kept outside Janus too.
   Behind Cloudflare or another CDN, set `JANUS_GEO_HEADER` for impossible-travel detection.
8. **Several instances:** supported. Browser sessions are in memory, so use sticky sessions at the load
   balancer (or add Spring Session JDBC). Background jobs are safe on every instance.

### Deploy with Docker

```bash
docker build -t janus .
docker run -p 8080:8080 \
  -e JANUS_ENV=production -e JANUS_SECURE_COOKIES=true \
  -e JANUS_ISSUER=https://id.example.com \
  -e JANUS_ENCRYPTION_KEY="$ENCRYPTION_KEY" \
  -e JANUS_DB_URL='jdbc:postgresql://db.example.com:5432/janus?sslmode=require' \
  -e JANUS_DB_USER=janus -e JANUS_DB_PASSWORD="$DB_PASSWORD" \
  janus
```

The image builds the console and the server in stages and runs as a non-root user.

Step by step for GitHub and Render: [below](#publish-on-github-and-deploy-on-render).

---

## Publish on GitHub and deploy on Render

### 1. Push to GitHub (Mac terminal)

Create an empty repository named `janus` on GitHub (no README, no .gitignore), then:

```bash
cd ~/Projects/janus                     # wherever you unzipped it
git init -b main
git add .
git status                              # check: no .env, no target/, no node_modules/
git commit -m "Janus: identity provider, governance, AI agent governance and threat detection"
git remote add origin https://github.com/coder024/janus.git
git push -u origin main
```

GitHub asks for a password the first time: use a personal access token (GitHub → Settings → Developer
settings → Personal access tokens), or install the GitHub CLI (`brew install gh`, then `gh auth login`).
The CI workflow in `.github/workflows/ci.yml` builds the console and runs every test on each push; the
badge at the top turns green when it passes.

### 2. A database

Render's free Postgres is deleted 30 days after you create it, so for anything you want to keep, use a
paid Render database or a free [Neon](https://neon.tech) project. From Neon, copy the **direct** (not
pooled) connection string and split it into the three variables Janus wants:

```
postgresql://USER:PASSWORD@HOST/DB?sslmode=require
→ JANUS_DB_URL      = jdbc:postgresql://HOST/DB?sslmode=require
  JANUS_DB_USER     = USER
  JANUS_DB_PASSWORD = PASSWORD
```

### 3. Deploy on Render

1. Render dashboard → **New** → **Blueprint** → connect GitHub → pick `janus`. Render reads [`render.yaml`](render.yaml).
2. Fill in the variables it asks for:
   - `JANUS_ISSUER`: the service's URL, `https://janus-xxxx.onrender.com` (Render shows it once the service exists; set it, then redeploy).
   - `JANUS_ENCRYPTION_KEY`: run `openssl rand -base64 32` and paste the result. Keep a copy in a password manager.
   - `JANUS_DB_URL`, `JANUS_DB_USER`, `JANUS_DB_PASSWORD` from step 2.
   - `JANUS_ADMIN_USERNAME` (your email) and `JANUS_ADMIN_PASSWORD` (12+ characters) for the first administrator.
3. **Apply**. The first build takes a few minutes. When the health check at `/actuator/health` passes, open the URL,
   sign in as the administrator, set up MFA, then delete `JANUS_ADMIN_USERNAME` and `JANUS_ADMIN_PASSWORD`.

For a portfolio demo with the TutorHub company instead, also set `JANUS_ENV=development` and
`JANUS_DEMO_SEED=true` (production mode refuses demo data on purpose). Never put real people in a demo instance.

On Render's free plan the service sleeps after 15 minutes without traffic and takes about a minute to wake.
While it sleeps, detections, SIEM delivery and signals pause and catch up when it wakes (nothing is lost:
they're queued in the database). For a security service that must react in seconds, use a paid instance.

### 4. Connect Rampart and Splunk in the cloud

- **Rampart** on Render: point its `RAMPART_OIDC_ISSUER` at your Janus URL. In Janus, add the receiver
  (*SIEM and signals* → *Receiver*: `https://rampart-xxxx.onrender.com/ssf/events`, audience `https://rampart-xxxx.onrender.com`),
  register a workload *Rampart event forwarder* with `janus-soc:events.write`, and give Rampart its client id and secret.
- **Splunk** (Splunk Cloud or your own): create an HEC token, then *SIEM and signals* → *Splunk* with your HEC URL
  (Splunk shows it next to the token) and the token, and install the [Splunk app](integrations/splunk). Janus
  only sends over https with a certificate it trusts, so HEC needs a real certificate, not Splunk's self-signed default.

---

## Operations

| Task | How |
|---|---|
| **Rotate the token signing key** | *Settings* → *Signing keys* → *Rotate*. New tokens use the new key; the old one stays in the JWKS. After at least one token lifetime, *Retire previous* |
| **Someone lost their phone** | Their profile → *Reset MFA* (ends their sessions); they enrol again at next sign-in. Confirm who is asking first |
| **Suspected compromise** | *Incidents* → the person's incident → *Sign out everywhere* (also ends their Rampart sessions), then *Suspend the person* while you investigate. The sign-in log shows IPs, countries, risk and policy results. Resolve with a verdict when done |
| **Password spraying** | Detected within 30 seconds: the IP is blocked for 24 hours automatically and an incident opens. Each account also locks for 15 minutes after 5 failures |
| **An AI agent misbehaves** | Its incident → *Suspend the workload*: tokens stop working at once. Or from *Workloads and agents* |
| **SIEM is down** | Nothing is lost: *SIEM and signals* shows the backlog and the last error; events go out when it's back |
| **Too many false alarms** | *Detections* → the rule → raise the threshold, widen the window, or switch it off. Every change is audited |
| **A provisioning target is failing** | *Settings* → *Provisioning* shows the app's error. Fix the token or URL on the app, then *Retry failed* |
| **Someone forgot their password** | *Forgot your password?* on the sign-in page (needs email). Without email: their profile → *Activation link*, sent through a channel you trust |
| **Someone lost a device with a passkey** | Their profile → *Sign-in methods* → *Remove* next to the passkey, then *Sign out everywhere* |
| **Rotate the SAML certificate** | *Settings* → *Sign-in methods* → *New certificate*, then give each SAML app the new certificate (or have it re-read the metadata). Plan it: apps reject the new signature until they're updated |
| **Email isn't arriving** | *Settings* → *Email* shows each message's result and the SMTP error. *Send me a test* checks the settings |
| **Audit evidence** | *Sign-ins and audit*. Every grant, revocation, approval, review decision, policy change and import is recorded with who and when |

Health: `GET /actuator/health` (public). Metrics: `/actuator/prometheus` (administrators).

---

## Development

```bash
./mvnw test            # unit tests
./mvnw verify          # + integration tests on real Postgres (Testcontainers)
```

No Docker? `JANUS_TEST_DB_URL=jdbc:postgresql://localhost:5432/janus_test ./mvnw verify`.
Console: keep the server running, then `cd web && npm run dev` (http://localhost:5173).

| Test | Proves |
|---|---|
| `OidcFlowIT` | Code + PKCE end to end with JWKS-verified tokens; roles only for the requesting app; refresh rotation rejects the old token; not-assigned people are refused, also through SSO; step-up MFA within one session; a code works once; enrolment at first MFA; report-only vs enforced policies; offboarding kills sessions, refresh and introspection; revoking one app's access leaves the other's tokens alone; key rotation keeps old tokens valid until retirement |
| `LifecycleIT` | Joiners get birthright access; future joiners wait for their start date; movers lose the old role's access but keep requested access; leavers lose everything and their approvals move up; contractors leave after their end date; HR import preview changes nothing, apply handles joiners, movers, leavers and bad rows |
| `GovernanceIT` | Manager-then-owner approval; denial needs a reason; no self-approval; managers request only for their reports; SoD blocks or warns; expiry; review recommendations, decisions and closing |
| `ScimServerIT` | Entra-shaped create, filter, PATCH, disable, delete, manager references and group membership; token checks; SCIM error format |
| `ProvisionerIT` | Accounts created, updated with roles and deactivated against a fake SCIM app; existing accounts adopted; outages retried; bad credentials fail at once; tokens encrypted |
| `ConsoleSecurityIT` | CSRF on writes; identical errors for unknown users; lockout; console roles; role change ends sessions; new installs require admin MFA; one-time activation links; append-only audit trail; security headers |
| `SamlIT` | SP-initiated sign-in over HTTP-Redirect and HTTP-POST; both signatures verified against the metadata certificate, as an SP would; a tampered NameID breaks the signature; audience, recipient and InResponseTo; unknown SPs, a foreign ACS URL and XXE are refused; assignment and step-up MFA apply, and the assertion then says MFA |
| `PasskeyIT` | Registration and passwordless sign-in with a software authenticator; a passkey satisfies the admin MFA policy and works as the second step after a password; replayed challenges, a counter going backwards (cloned key) and another website's origin are refused; disabled people and removed passkeys can't sign in |
| `FederationIT` | Against a fake OpenID provider with its own keys: sign-in with PKCE, state and nonce; no account here means no sign-in; domain limits; forged signatures, wrong audience, wrong nonce, unverified email and login CSRF are refused; the provider's MFA counts only when trusted; Microsoft providers must name one tenant |
| `EmailIT` | Joiners get their activation email after the transaction commits; password reset by email, same answer for unknown addresses, one-time links, other sessions ended; at most 3 reset links an hour |
| `WorkloadIT` | Client credentials give short-lived tokens with only granted scopes and the right audience; the kill switch refuses tokens and records why; high-risk scopes need a reason and end within 90 days; token exchange gives `sub` = the person and `act` = the agent, refuses scopes the person isn't entitled to and agents not allowed to delegate; owners leaving hand workloads to their manager or suspend them; unused scopes and agents acting alone are found |
| `ThreatIT` | Password spraying opens an incident and blocks the IP before passwords are checked; impossible travel signs the person out, raises their risk, and sends verified CAEP signals that are lowered again on resolve; analysts assign, contain and resolve with a verdict, auditors can't act; Splunk HEC gets OCSF events and keeps them through an outage; webhooks are HMAC-signed and carry findings with ATT&CK techniques; outbound endpoints need https; events in need a live workload token with the right scope, honour the kill switch, and are idempotent; a person under investigation revealing a vault password is critical; blocked IPs get no workload tokens; workloads probing for scopes are flagged |
| `TotpTest` | RFC 6238 test vectors, clock drift window |

---

## Architecture

```mermaid
flowchart LR
    Person["People<br/>(browser)"] --> Console["Console + My Access<br/>(React)"]
    Person --> Apps["Your applications"]
    Apps -->|"OIDC: authorize, token, JWKS"| AS
    Apps -->|"SAML 2.0: AuthnRequest, signed Response"| SAML
    Upstream["Entra ID / Google"] -->|"OIDC sign-in"| Flow
    HR["HR export (CSV)"] --> Lifecycle
    Entra["Entra ID / Okta"] -->|"SCIM 2.0 in"| ScimIn

    subgraph Janus["Janus (Spring Boot)"]
        Console --> API["/api"]
        AS["Authorization server<br/>(Spring Authorization Server)"]
        Flow["Sign-in flow:<br/>password, passkey, upstream"] --> Guard
        Guard["Per-app guard:<br/>assignment + Conditional Access + step-up"] --> AS
        Guard --> SAML["SAML identity provider"]
        API --> Lifecycle["Lifecycle<br/>joiner, mover, leaver"]
        ScimIn["SCIM server"] --> Lifecycle
        Lifecycle --> Rules["Birthright rules"]
        API --> Gov["Requests, reviews,<br/>separation of duties"]
        Rules --> Grants["Grants<br/>(the only code that changes access)"]
        Gov --> Grants
        Grants --> Queue["Provisioning queue"]
        Det["Detections, incidents,<br/>response"] --> Guard
        Det --> Out["SIEM outbox<br/>Shared Signals outbox"]
        Gov --> Mail["Email (after commit)"]
        Lifecycle --> Mail
    end

    Grants --> DB[(Postgres)]
    AS --> DB
    Queue -->|"SCIM 2.0 out"| Apps
    Out -->|"Splunk HEC, webhooks (OCSF)"| SIEM["Splunk / SIEM"]
    Out -->|"CAEP / RISC"| Rampart["Rampart and other receivers"]
    Rampart -->|"security events"| Det
```

```
src/main/java/io/janus
├── auth/        sign-in API and flow, sessions, MFA (TOTP), the per-app guard, security filter chains
├── oidc/        authorization server setup, claims, signing keys, client registration
├── saml/        SAML identity provider: metadata, requests, signed responses, its key, the playground SP
├── passkey/     WebAuthn registration and sign-in (webauthn4j)
├── federation/  sign in with Microsoft Entra ID, Google or another OpenID provider
├── mail/        SMTP delivery after commit, the email templates
├── workload/    non-human identities: AI agents, scopes, token rules, findings, compliance checks
├── threat/      detections, incidents and response, SIEM export (OCSF), Shared Signals, events in
├── access/      Conditional Access, sign-in risk, the sign-in log
├── identity/    people, groups, passwords, one-time links
├── catalog/     applications, entitlements, grants
├── lifecycle/   joiner/mover/leaver, birthright rules, HR import
├── governance/  access requests, access reviews, separation of duties
├── scim/        inbound SCIM server, outbound provisioning worker
├── admin/       console and My Access APIs
├── common/      config, encryption, audit, errors, production checks
└── demo/        first-run bootstrap and the TutorHub demo
web/             the console (React, TypeScript, Vite, Tailwind)
```

Why it's built this way: [`docs/decisions`](docs/decisions): Spring Authorization Server, plain SQL,
per-app access decisions, fast revocation, birthright rules, review recommendations, the provisioning
queue, secrets at rest, one sign-in flow for every method, SAML without OpenSAML, passkeys as MFA,
federation without account creation, email after commit, detections as SQL with incidents per subject, a transactional SIEM outbox, and Shared Signals for revocation.

## Roadmap

Per-tool-call audit from an MCP gateway (beyond token issuance) · workload identity federation, so
Kubernetes, GitHub Actions and cloud workloads use their own OIDC tokens instead of a client secret ·
sender-constrained tokens (DPoP) for agents · human approval for a single high-risk agent action ·
SAML single logout, signed AuthnRequests and encrypted assertions · device posture in Conditional Access ·
passkey-only accounts · just-in-time privileged access (see [Rampart](https://github.com/coder024/rampart)).

Security operations next: per-person behaviour baselines (usual hours, devices, apps) on top of the fixed
rules · SSF stream management API, so receivers register themselves · SOAR-style playbooks with approval
steps · a Sigma rule importer · ingesting Entra ID and Okta sign-in logs.

**Stack:** Java 21, Spring Boot 4.2, Spring Authorization Server (Spring Security 7), Postgres, Flyway,
JdbcClient, webauthn4j, Nimbus JOSE, JDK XML Signature, Jakarta Mail · React 19, TypeScript, Vite, Tailwind CSS · JUnit 5, Testcontainers · Docker, GitHub Actions.
