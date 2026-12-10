# Phase 4 – Detection (Microsoft Sentinel)

## Goal

Stream Microsoft Entra ID logs into Microsoft Sentinel and build detections that protect the tenant's most sensitive account: the break-glass (emergency access) account created in [Phase 1](../phase-1-identity/). Then handle the resulting incidents the way a SOC analyst would.

## Architecture

```
Entra ID              →  Diagnostic setting  →  Log Analytics workspace  →  Microsoft Sentinel  →  Defender portal
(sign-ins, changes)      (copies the logs)       (stores them as tables)     (rules, incidents)      (triage, hunting)
```

| Component | Role |
|---|---|
| **Log Analytics workspace** | Stores logs as KQL-queryable tables (`SigninLogs`, `AuditLogs`). Daily cap of 0.1 GB as a cost safety net |
| **Microsoft Sentinel** | SIEM layer: analytics rules, alerts, incidents |
| **Defender portal** | Where Sentinel is now managed; the Azure portal experience is being retired |
| **Entra ID data connector** | Creates the Entra diagnostic setting that streams **sign-in** and **audit** logs to the workspace. Other log types left off to control cost |

**Why:** Entra keeps sign-in logs for a limited time and can't alert on them. In Sentinel they are retained, searchable with KQL, correlated with other data and able to raise incidents.

---

## Validating the data before writing detections

Before building any rule I explored the raw data to understand what the fields contain.

![Sign-in logs explored with KQL](01-signinlogs-explore.png)

Expanding a single sign-in shows exactly how Entra evaluated the Phase 1 Conditional Access policies: CA001 and CA003 **success** (MFA required and satisfied), CA002 **notApplied** (browser sign-in, not legacy authentication). This is how a real "why was I blocked?" ticket is troubleshot.

![A sign-in record showing Conditional Access evaluation](02-signin-ca-policies.png)

---

## Detection 1 – Break-glass account sign-in

| Property | Value | Reasoning |
|---|---|---|
| Rule type | **Near-real-time (NRT)** | Runs every minute and handles ingestion delay itself. Reserved for the most time-critical detections |
| Severity | High | Any use is either an emergency or an attack |
| MITRE ATT&CK | Initial Access, Privilege Escalation – **T1078** Valid Accounts | The attacker logs in with real credentials; nothing is exploited |
| Match on | **Object ID**, not username | A username can be renamed, which would silently break the rule. The Object ID never changes |
| Results | **Successes and failures** | A failed attempt means someone knows the account exists and is guessing – an early warning |
| Entities | Account (AadUserId), IP (Address) | Lets Sentinel link incidents sharing a user or IP and lets analysts pivot to everything else that account or IP did |

**Why this account:** it's a permanent Global Administrator excluded from Conditional Access, so it bypasses MFA. Normal usage is zero, so every hit is worth investigating – no baseline or tuning needed.

```kql
SigninLogs
| where UserId == "<BREAK-GLASS-OBJECT-ID>"
| project TimeGenerated, UserPrincipalName, UserId, ResultType, ResultDescription,
          IPAddress, Location, AppDisplayName, ConditionalAccessStatus
```

**Tested manually before turning it into a rule** – a rule with a typo in the ID doesn't error, it just never fires. The test caught a failed attempt (`50126`, wrong password), a forced password change (`50055`) and a success with `ConditionalAccessStatus: notApplied`, proving the Phase 1 exclusion works.

![Detection query tested against real sign-ins](03-breakglass-query-test.png)

**Result:** a test sign-in produced a High-severity incident within minutes. The incident graph links the account to the source IP – a direct result of the entity mapping.

![Incident with account and IP entities linked](04-breakglass-incident-graph.png)

---

## Detection 2 – Break-glass account modified

**Why a second rule:** the sign-in rule catches an attacker *using* a backdoor; this one catches them *building* it. An attacker with Global Admin might reset the break-glass password or add their own MFA method, then wait weeks before signing in (persistence). Some changes – disabling or deleting the account – are harmful even if it's never used.

| Property | Value | Reasoning |
|---|---|---|
| Rule type | **Scheduled**, every 5 minutes, 5-minute look-back | The standard rule type; NRT rules are limited per workspace |
| MITRE ATT&CK | Persistence, Privilege Escalation – **T1098** Account Manipulation | |
| Entities | **The actor** (who made the change) and their IP | The break-glass account is the victim; the actor is the compromised admin or insider you'd investigate and contain |

```kql
AuditLogs
| where TargetResources has "<BREAK-GLASS-OBJECT-ID>"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| extend ActorIP = tostring(InitiatedBy.user.ipAddress)
| where Actor != "Microsoft password reset service"
| project TimeGenerated, OperationName, Result, Actor, ActorIP
```

`InitiatedBy` is a nested field holding either a user or an app; `coalesce()` takes whichever is present so changes made by applications are still captured.

![Audit log events for a single password reset](07-auditlogs-breakglass-changes.png)

### Tuning: one password reset, six incidents

The first version produced **six incidents for a single password reset**. One reset generates a burst of audit events, most of them automatic follow-ups from the *Microsoft password reset service*.

![Six incidents from one password reset](08-noisy-modified-incidents.png)

That's alert fatigue – the way analysts learn to ignore a rule. I tuned it rather than disabling it:

1. **Narrow exclusion in the query:** dropped only events from the Microsoft password reset service. The meaningful event (`Reset password (by admin)`, with a real actor) is still captured
2. **Event grouping:** all matches in a run become one alert
3. **Incident grouping:** all alerts from the rule within an hour become one incident

A retest produced a single incident.

**Why not exclude all app-initiated changes?** Because an attacker who compromises an app registration (service principal) with Graph permissions can reset passwords or add MFA methods without signing in as an admin – and apps don't do MFA. Excluding all apps would create exactly the blind spot attackers use. Every exclusion is a potential blind spot, so I kept it as narrow as possible.

---

## Incident handling

Detection is only half the job. Each test incident was worked through a full triage loop:

1. **Assigned** to an owner – unassigned incidents are the ones nobody is working
2. **Investigated** – time, IP and account checked against the known test activity
3. **Commented** – reason for closure recorded for the next analyst or an auditor
4. **Classified** – *Benign Positive / Security Testing*. Classifications feed SOC metrics and show whether a rule needs tuning
5. **Closed**

![Incidents classified and closed](05-incidents-closed.png)

The incident's activity log records every action, who took it and when – the audit trail for the case.

![Incident activity audit trail](06-incident-audit-trail.png)

### How I'd triage a real alert

If this fired at 3am from an unrecognised IP:

1. **Did it succeed?** A success means assuming a Global Admin is compromised
2. **Is anyone legitimately using it?** Check with on-call admins first
3. **If not – contain first:** disable the account, revoke sessions, reset the password. Blocking the IP alone is weak; IPs are near the bottom of the Pyramid of Pain and trivially changed
4. **Scope:** query `AuditLogs` for everything the account did after signing in (new users, role changes, Conditional Access edits, MFA methods) and pivot on the IP entity

A location of "GB" doesn't make it safe – attackers use local VPNs and residential proxies. And disabling break-glass removes your emergency route, which is why production tenants have **two**.

---

## Detection as code

Both rules are stored as JSON in [`detections/`](detections/), in the format accepted by the Sentinel REST API, with the Object ID replaced by a placeholder. Rules kept in Git can be reviewed like code, version-controlled and redeployed to any workspace:

```bash
az rest --method put \
  --url "https://management.azure.com/subscriptions/<SUB-ID>/resourceGroups/<RG>/providers/Microsoft.OperationalInsights/workspaces/<WORKSPACE>/providers/Microsoft.SecurityInsights/alertRules/breakglass-signin?api-version=2024-09-01" \
  --body @detections/breakglass-signin.json
```

---

## Problems I hit and how I fixed them

1. **My own Conditional Access policy locked out the subscription owner.** The personal Microsoft account that created the subscription is an external user in the tenant, and the new MFA policies blocked its sign-in. It was the subscription's only permanent Owner. I recovered by temporarily enabling **elevated access** for a Global Administrator (User Access Administrator at root scope), assigning Owner through the **Azure CLI** when the portal's PIM wizard kept failing, then switching elevation back off. A real-world example of why break-glass accounts and report-only rollouts exist, and of how separate the Entra and Azure RBAC permission layers are.
2. **Stale permissions.** New role assignments weren't recognised until I fully signed out and back in.
3. **Sentinel management moved to the Defender portal.** After onboarding the workspace, the Azure portal's Analytics page redirected to Defender, which took around an hour to finish provisioning.
4. **I forgot the break-glass password.** I reset it as an admin, which forced a password change at next sign-in (logged as `50055`). In production this is why emergency accounts are **tested on a schedule** – an emergency account nobody can sign into is useless in an emergency.
5. **Noisy detection.** Covered in the tuning section above.

---

## What I would add in production

- **Alert on missing data** – no `SigninLogs` received for 60 minutes could mean the diagnostic setting was deleted to blind the SOC
- **Alert on diagnostic setting changes and on elevated access** – both are ways a Global Admin can disable monitoring or take over Azure
- **A watchlist** of emergency access accounts instead of hard-coded IDs, so both rules cover every break-glass account automatically
- **A playbook** to notify on-call immediately when either rule fires
- **Two break-glass accounts** using FIDO2 security keys, tested quarterly

---

*Usernames, Object IDs, tenant details and IP addresses are redacted in all screenshots.*

## Skills demonstrated

Log Analytics and Sentinel deployment · Entra ID data connectors · KQL (filtering, projection, nested dynamic fields, `coalesce`) · NRT and scheduled analytics rules · entity mapping · MITRE ATT&CK mapping · detection testing · alert tuning and grouping · incident triage and classification · detection as code · Azure RBAC troubleshooting
