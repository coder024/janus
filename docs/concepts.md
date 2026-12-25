# Identity and security terms, and where Janus and Rampart do them

Job descriptions for IAM and identity security roles use a lot of shorthand. This page says what each term
means in one or two lines, and where to see it working in Janus or [Rampart](https://github.com/coder024/rampart).

## Identity and access management (IAM)

| Term | What it means | Where |
|---|---|---|
| **IAM** | Deciding who can get into which systems, and proving it | All of Janus |
| **SSO** | One sign-in for many apps. **OIDC** (OpenID Connect, JSON tokens) for modern apps, **SAML 2.0** (signed XML) for older enterprise apps | *Applications*; [Connect an application](../README.md#connect-an-application) |
| **MFA, passkeys** | A second proof besides the password; passkeys (WebAuthn/FIDO2) replace the password with a device key and resist phishing | *Security* in My Access; `PasskeyIT` |
| **Federation** | Signing in with another company's identity provider (Microsoft Entra ID, Google) | *Settings* → *Sign-in methods* |
| **OAuth 2.0 scopes, client credentials** | How an app or a machine gets a token for an API, limited to certain actions | *Workloads and agents* |
| **SCIM 2.0** | A standard REST API for creating, updating and deactivating accounts in another system | Inbound: Entra ID or Okta provisions into Janus. Outbound: Janus provisions into apps (`ProvisionerIT`) |
| **JML (joiner, mover, leaver)** | Giving access on day one, changing it when someone changes team, removing all of it when they leave | *Lifecycle*, HR import, start and end dates |

## Identity governance and administration (IGA), what SailPoint Identity Security Cloud does

| Term | What it means | Where |
|---|---|---|
| **Birthright access, RBAC, ABAC** | Access given automatically by role (department, title) or any attribute | *Lifecycle* → rules |
| **Access requests** | People ask for access; their manager and the app owner approve | *Request access*, *Approvals* |
| **Access certification / review** | Managers or owners regularly confirm each person still needs their access | *Access reviews*, *Governance* |
| **SoD (separation of duties)** | Pairs of access nobody may hold together, like "create vendor" and "pay vendor" | *Governance* → *Separation of duties* |
| **Entitlement** | One specific permission in one app (Kosh admin, Code Host maintainer) | Each application's page |
| **Identity security** | IGA plus risk: who has access they shouldn't, which identities are being attacked | *Overview*, *Threat overview* |

## Privileged access management (PAM), what CyberArk does

| Term | What it means | Where |
|---|---|---|
| **Vault, safe** | Encrypted store for the most powerful passwords (root, database admin, break-glass) | Rampart *Safes* |
| **Checkout, dual control** | Ask for a password with a reason; someone else approves | Rampart *Approvals* |
| **Credential rotation** | Change the password on the real system after use and on a schedule | Rampart rotators (Postgres, Linux over SSH) |
| **Session and secret audit** | A tamper-evident record of who saw which password when | Rampart *Audit trail* → *Verify the chain* |

## Non-human identities (NHI) and AI agents

| Term | What it means | Where |
|---|---|---|
| **NHI** | Service accounts, API keys, integrations and AI agents: identities that aren't people, now outnumbering people | *Workloads and agents* |
| **Least privilege** | Only the scopes it uses, each with a reason, high-risk ones time-limited | *Least privilege* tab |
| **Delegation (token exchange, RFC 8693)** | An agent acting for a person gets only what both may do; the token names both | Munim support agent's *Token activity* |
| **Kill switch** | Stop an agent and revoke its tokens at once | *Suspend* on a workload or from an incident |

## Zero Trust

| Term | What it means | Where |
|---|---|---|
| **Zero Trust** | Never trust because of network location or an earlier sign-in; check identity, device, risk and policy on every access | Conditional Access on every app sign-in |
| **Conditional Access** | Rules that block or require MFA depending on who, what app, where and how risky | *Conditional Access*, *What if* |
| **Continuous access evaluation (CAEP)** | When risk changes, apps that already let someone in are told and act, instead of waiting for the session to expire | Janus → Rampart signals (`ThreatIT`, `signals_test.go`) |

## Security operations (SOC)

| Term | What it means | Where |
|---|---|---|
| **SOC** | The team that watches for attacks and responds, around the clock | Janus *Security operations* |
| **ITDR** | Identity threat detection and response: spotting attacks on identities (spraying, stolen sessions, MFA fatigue) and containing them | *Detections*, *Incidents* |
| **SIEM** | Central log store and search for all security events, where SOC analysts correlate across systems | Janus streams to it |
| **Splunk, SPL, HEC, CIM** | The most common SIEM; its search language; its HTTP Event Collector for receiving events; its Common Information Model (standard field names) | *SIEM and signals*; [`integrations/splunk`](../integrations/splunk) |
| **Correlation search** | A scheduled SIEM search that joins events from several sources into one alert | "Privileged password revealed after a high-risk sign-in" in the Splunk app |
| **SOAR** | Automated response playbooks | Automatic responses on detections; webhooks to a SOAR |
| **MITRE ATT&CK** | The catalogue of attacker techniques (T1110 brute force, T1078 valid accounts…) used to describe detections | Every detection and alert |
| **OCSF** | Open Cybersecurity Schema Framework: a shared event format so tools don't each need a parser | Every event Janus sends |
| **Incident, triage, containment** | One case per attacked subject; decide if it's real; stop the damage | Incident page: assign, respond, resolve |
| **MTTA, MTTR** | Mean time to acknowledge and to resolve: how fast the SOC reacts | *Threat overview* |
| **UEBA** | User and entity behaviour analytics: learning what's normal per person | Roadmap |

## Compliance

| Term | What it means | Where |
|---|---|---|
| **SOC 2, ISO 27001** | Audit frameworks; access control and logging are a large part of both | *Compliance* (live checks, CSV evidence) |
| **Audit evidence** | Records showing controls worked: approvals, reviews, revocations, who signed in | *Sign-ins and audit*, SIEM export |
