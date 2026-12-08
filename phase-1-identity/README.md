# Phase 1 – Identity Security (Microsoft Entra ID)

## Goal

Secure identity in a new Microsoft Entra ID tenant using zero trust principles: strong authentication for everyone, no standing admin rights, and a safe way back in if something goes wrong.

## Environment

- Azure free account with its own Entra ID tenant
- Microsoft Entra ID P2 (trial), needed for Conditional Access and Privileged Identity Management (PIM)
- Test identities:
  - `user1`, `user2` – standard users, in the **Lab Users** group
  - `labadmin` – admin candidate, in the **Lab Admins** group, with no standing admin rights

---

## What I built

### 1. Emergency access (break-glass) account

- Cloud-only account, not dependent on any other identity system
- **Permanently** assigned Global Administrator, deliberately not managed through PIM so it works even if PIM doesn't
- Long random password stored in a password manager, with its own MFA method
- **Excluded from every Conditional Access policy**

**Why:** if a Conditional Access policy is misconfigured, MFA fails, or the normal admin accounts are compromised or locked out, this account is the way back in. Because it should never be used day to day, any sign-in on it should be treated as either an emergency or an attack.

### 2. Native admin account

I signed up to Azure with a personal Microsoft account, which appears in the tenant as an **external user** (`#EXT#`). I created a native, cloud-only admin account for day-to-day administration instead, and granted it **Owner** on the Azure subscription separately (see the Entra roles vs Azure RBAC note below).

### 3. Conditional Access

I replaced Entra ID security defaults with three Conditional Access policies:

| Policy | Users | Target | Control | Purpose |
|---|---|---|---|---|
| **CA001 – Require MFA – All users** | All users, excluding break-glass | All resources | Require MFA | Baseline MFA for every sign-in |
| **CA002 – Block legacy authentication** | All users, excluding break-glass | All resources; client apps: Exchange ActiveSync and Other clients | Block access | Legacy protocols can't perform MFA and are commonly used for password spraying |
| **CA003 – Require MFA – Azure management** | All users, excluding break-glass | Azure management | Authentication strength: MFA | Protects the admin plane independently of CA001, and allows a stronger requirement for admins later |

**Validation**

- **CA001 ran in report-only mode first.** The sign-in logs' Report-only tab showed the policy would have required MFA, confirming it matched correctly before enforcement.
- **What If tool:** confirmed CA001 applies to `user1` and does **not** apply to the break-glass account, proving the exclusion works.
- **What If tool:** confirmed CA002 applies when the client app is "Other clients" (legacy authentication).
- Checked the admin account had an MFA method registered before switching CA001 on, to avoid locking it out.

**CA001 in report-only mode** – the sign-in log shows the policy would have required MFA:

![CA001 report-only result in the sign-in logs](ca001-report-only.png)

**What If – user1:** CA001 applies.

![What If result showing CA001 applies to user1](whatif-user1.png)

**What If – break-glass account:** CA001 does not apply, because of the exclusion.

![What If result showing CA001 does not apply to the break-glass account](whatif-breakglass.png)

### 4. Privileged Identity Management (just-in-time admin)

- `labadmin` made **eligible**, not active, for the **Security Administrator** role
- Activation settings:
  - Maximum duration **2 hours**
  - **MFA** required on activation
  - **Justification** required
  - **Approval** required from a separate admin account

**Validation** – full workflow recorded in the PIM resource audit log:

| Step | Actor |
|---|---|
| Eligible assignment created | Admin |
| Role activation settings updated | Admin |
| Activation requested, with justification | labadmin |
| Approval requested | labadmin |
| Request approved | Admin (a different account – separation of duties) |
| Role activated, expiring automatically after 2 hours | labadmin |

![PIM resource audit log showing the request, approval and activation](pim-audit.png)

The active assignment, ending exactly 2 hours after activation:

![PIM active assignment with its end time](pim-active.png)

**Why:** standing admin rights are a prime target for attackers. With PIM, `labadmin` holds no admin rights by default; they are granted on request, for a limited time, with MFA, a recorded reason, approval and a full audit trail.

---

## Problems I hit and how I fixed them

1. **Accidental second tenant.** Activating the P2 trial from my personal (external) Microsoft account created a brand-new tenant, separating the licence from my Azure subscription. External personal accounts can't buy or trial business products in a tenant, so Microsoft created a new one. I created a native admin account in the original tenant, activated the trial from there, and left the extra tenant to lapse.

2. **Entra roles vs Azure RBAC.** Signed in as the break-glass Global Administrator, Cost Management reported no supported subscription. Entra roles control the directory; they give **no access to Azure subscriptions** by default. Subscription access comes from Azure RBAC roles such as Owner or Contributor. (A Global Administrator can elevate themselves to subscription access, which is why that setting should be monitored.)

3. **"Time duration specified exceeds maximum allowed" in PIM.** The role's assignment settings cap how long an eligible assignment can last. I used permanent eligibility, which is acceptable because eligibility grants nothing until activated, and each activation is still limited to 2 hours.

4. **Admin account with no MFA method registered.** Spotted before enforcing CA001 and registered a method first, with the break-glass account as a fallback.

---

## What I would change in production

- **Phishing-resistant MFA** (FIDO2 security keys or Windows Hello for Business) for admins, by raising CA003's authentication strength
- **Two break-glass accounts** using FIDO2 keys, with **alerts on any sign-in** (planned for a later phase using Microsoft Sentinel)
- **Longer report-only periods** before enforcing policies, reviewing sign-in logs for anything that would break
- **Named locations, device compliance and risk-based policies** (Entra ID Protection sign-in and user risk)
- **Time-bound eligibility with regular access reviews** instead of permanent eligibility
- **Approval for all highly privileged roles**, especially Global Administrator

---

*Tenant names and user principal names are redacted in all screenshots.*

---

## Skills demonstrated

Conditional Access design and safe rollout · emergency access planning · Privileged Identity Management and just-in-time access · Entra roles vs Azure RBAC · troubleshooting identity and licensing issues

Aligned with the identity and access domain of Microsoft **SC-500: Cloud and AI Security Engineer Associate**.
