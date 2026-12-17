# Phase 2 + 3 – Infrastructure as Code and Cloud Security Posture

**Terraform · Checkov · Microsoft Defender for Cloud · Defender for Servers (JIT, MDE) · KQL**

I built Azure infrastructure from code with security problems planted on purpose, then caught them twice: once **before deployment** by scanning the code with Checkov, and once **after deployment** by Microsoft Defender for Cloud scanning the live environment. Then I exposed a VM to the internet for about 22 hours to see what attacks it received, before fixing everything in code and showing the attacks stop.

## Results at a glance

| | Before | After |
|---|---|---|
| RDP (3389) | Open to the whole internet, 24/7 | Closed; opened on request via JIT, for 1 IP, for up to 3 hours, logged |
| Checkov | 12 failed | **0 failed**, 7 risk acceptances written into the code |
| Storage account | HTTP allowed, anonymous blob access, reachable from any network, shared keys | HTTPS + TLS 1.2 only, no public access, Entra ID auth only, soft delete |
| Scanners reaching the VM | 4–13 unique IPs every hour | **0** |
| Password attacks | 281 failed logons from 8 IPs | Can't reach the VM |
| Successful attacker logons | **0** | **0** |

---

## 1. The insecure baseline

`main.tf` and `vm.tf` build a resource group, VNet, subnet, NSG, storage account and a Windows Server 2022 VM with a public IP. Planted problems:

| Planted issue | Setting |
|---|---|
| RDP open to the internet | NSG rule allowing TCP 3389 from `*` at priority 100 |
| Unencrypted HTTP to storage | `https_traffic_only_enabled = false` |
| Anonymous public blob access possible | `allow_nested_items_to_be_public = true` |
| Storage reachable from any network | `public_network_access_enabled = true` |

The VM password comes from a `sensitive` Terraform variable supplied via an environment variable (`TF_VAR_admin_password`), so it's never in the code. `lifecycle { ignore_changes = [admin_password] }` stops Terraform trying to reset it on every run.

**Region:** the lab runs in **Sweden Central**. Every B-series VM size was restricted for this subscription in UK South, UK West, North Europe, West Europe and France Central (`NotAvailableForSubscription`). For a real NHS workload, data residency rules would decide the region before cost or capacity did.

## 2. Before deployment: Checkov

`checkov -d .` on the baseline (before the VM was added): **29 passed, 12 failed**.

![Checkov baseline findings](screenshots/01-checkov-baseline.png)

### What the scanner got wrong

- **False negative: CKV_AZURE_3 (HTTPS only) passed** even though HTTPS enforcement was off. The check looks for the attribute's old name (`enable_https_traffic_only`). Version 4 of the azurerm provider renamed it to `https_traffic_only_enabled`, so the scanner never saw the insecure setting.
- **False positive: CKV_AZURE_44 (TLS version) failed**, but the provider already defaults to TLS 1.2. Checkov flags it because the value isn't written explicitly.

**Lesson:** a "pass" means the tool didn't find a problem, not that there isn't one.

## 3. After deployment: Defender for Cloud

Defender for Cloud (Foundational CSPM, plus 30-day trials of **Defender CSPM** and **Defender for Servers Plan 2**) assessed the live resources.

**It caught Checkov's false negative.** "Secure transfer to storage accounts should be enabled" came up straight away. This is why you need two layers: a code scanner only knows the code, while a posture tool sees what Azure actually deployed.

![Defender: secure transfer recommendation](screenshots/02-defender-secure-transfer.png)

Once the VM existed, Defender flagged the open RDP rule with **"Management ports of virtual machines should be protected with just-in-time network access control"**, mapped to **MITRE T1133 External Remote Services**.

![Defender: JIT recommendation, risk level Low](screenshots/04-defender-jit-recommendation.png)

Defender rated it **Low risk**, even with RDP open to the internet. Defender CSPM calculates risk as **likelihood × impact**. Likelihood was high (the port was exposed and being scanned), but impact was low: the VM held no data, had no managed identity, and had no attack path to anything valuable. Put the same rule on a VM with access to a patient database and the risk would jump. This is the difference between **severity** (how bad an issue is in general) and **risk** (how bad it is *here*).

Notably, Defender said nothing about the RDP rule while no VM sat behind it, but Checkov flagged it in the code from day one. Checkov catches the **latent** misconfiguration; Defender rates the **actual** exposure.

## 4. What happened to the exposed VM

RDP was confirmed open from outside:

![RDP reachable: TcpTestSucceeded True](screenshots/03-rdp-open-before.png)

The VM was onboarded to **Microsoft Defender for Endpoint** (installed automatically as the `MDE.Windows` extension by Defender for Servers), so every connection and logon attempt was recorded and queryable with KQL in Advanced hunting.

### Scanning started within minutes

```kql
DeviceNetworkEvents
| where DeviceName startswith "vm-lab-01" and LocalPort == 3389
| summarize UniqueIPs = dcount(RemoteIP) by bin(Timestamp, 1h)
| render columnchart
```

![Unique scanners per hour, first afternoon](screenshots/05-scanners-per-hour.png)

**73 different IPs** probed port 3389 in the first ~9 hours. At first these were only `ConnectionAttempt` and `InboundConnectionAccepted` events, meaning **reconnaissance** (checking the port answers), with no passwords tried.

### Then the password guessing began

```kql
DeviceLogonEvents
| where DeviceName startswith "vm-lab-01" and ActionType == "LogonFailed"
| summarize Attempts = count(), Accounts = make_set(AccountName) by RemoteIP
```

![Failed logons by source IP](screenshots/06-failed-logons-by-ip.png)

By the next morning: **281 failed logons from 8 IPs.**

```kql
// Distributed attack: one username attacked from many IPs
DeviceLogonEvents
| where DeviceName startswith "vm-lab-01" and ActionType == "LogonFailed"
| where Timestamp > ago(24h)
| summarize SourceIPs = dcount(RemoteIP), Attempts = count() by AccountName
```

![Usernames attempted](screenshots/07-usernames-tried.png)

### Who the attackers were

| Source | Attempts | What it looked like | AbuseIPDB |
|---|---|---|---|
| Fixed-line ISP, Bangladesh | **159** (`administrator`, `admin`, `user`, `pc`) | Probably a compromised home/business device in a botnet | 47%, only 12 reports |
| DigitalOcean, US | 75, **12 different usernames** including `azureuser` | Password spraying from a rented server | **0%**, one report from 4 years ago |
| Hetzner, Germany | 3 | Fresh brute-force campaign on a rented server | 100%, 666 reports in 8 days |
| DigitalOcean (`…binaryedge.ninja`) | 1, blank username | **BinaryEdge**, a commercial internet scanner, fingerprinting the RDP service | 100% |

![AbuseIPDB: the IP responsible for most attempts](screenshots/08-abuseipdb-main-attacker.png)

![AbuseIPDB: BinaryEdge scanner](screenshots/09-abuseipdb-binaryedge-scanner.png)

**What this shows:**
- **A reputation score isn't the threat to you.** The "47%" IP made more than half of all attempts, the password sprayer had a **clean 0% score**, and a "100% Critical" IP was a scanning company that never tried a password. The score says what an IP has done to everyone; your own logs say what it did to you.
- **Network type matters.** Rented servers are cheap and disposable. Residential IPs belong to unaware victims and get blocked less often, which is why attackers route through them.
- **Default usernames are guessable.** Many attempts used `administrator`, which Azure renames on Windows VMs, so it can't succeed. But one spraying IP tried `azureuser`, the username used throughout Microsoft's own docs, which was the real account. A 24-character random password was the only thing in the way.
- **Blocking IPs wouldn't have worked.** Eight attackers in one night, with more arriving all the time and residential IPs that get reassigned. A block-list starts from "everyone allowed" and never finishes. JIT is an allow-list.

### No attacker got in

```kql
DeviceLogonEvents
| where DeviceName startswith "vm-lab-01"
| where ActionType == "LogonSuccess"
| where LogonType in ("RemoteInteractive", "Network")
```

![No successful remote logons](screenshots/10-no-successful-logons.png)

Once an attacker had tried the real username, confirming there were **no successful logons** came before any fix. The conclusion is based on evidence, not assumption.

### Detection ideas from the data

A simple "more than 10 failures from one IP in an hour" rule catches classic brute force, but misses:
- **low-and-slow** attacks that stay under the threshold → use longer windows (24h / 7d)
- **password spraying** (one IP, many usernames) → `dcount(AccountName) by RemoteIP`
- **distributed brute force** (one username, many IPs) → `dcount(RemoteIP) by AccountName`
- **credential stuffing** (very few failures) → alert on a **successful** remote logon from an unexpected IP. With JIT in place, legitimate RDP only comes from approved IPs during approved windows, so this rule produces almost no false positives.

## 5. The fixes, in code

### Close RDP: the `security_rule = []` gotcha

```hcl
resource "azurerm_network_security_group" "app" {
  # ...
  security_rule = []

  # Defender for Cloud JIT adds and removes rules on this NSG at runtime.
  # Ignore them so Terraform doesn't delete JIT's deny/allow rules.
  lifecycle {
    ignore_changes = [security_rule]
  }
}
```

**Deleting the rule block isn't enough.** In the azurerm provider, a missing `security_rule` block means "not managed by Terraform", so the existing rule would stay open and the plan would say *No changes*. `security_rule = []` states explicitly that there should be no custom rules.

![RDP closed: TcpTestSucceeded False](screenshots/11-rdp-closed.png)

### Enable JIT (Defender for Servers Plan 2)

JIT configured for **port 3389 only** (SSH and WinRM removed, since they're never used here), with a maximum request time of 3 hours. JIT adds a **deny** rule at priority 4096 with source `*`. That blocks the internet **and other machines inside the VNet** (the default `AllowVnetInBound` rule at 65000 would otherwise allow them), which stops lateral movement.

**Order matters.** The old allow rule at priority 100 would have beaten JIT's deny at 4096 (lowest number wins), so it had to be removed *before* JIT could protect anything.

### Infrastructure as code vs. a runtime security tool: drift

JIT changes the NSG outside Terraform. The next plan wanted to **delete JIT's rule**:

![Terraform plan trying to remove JIT's rule](screenshots/12-terraform-drift-jit.png)

The same conflict occurs whenever a security tool (JIT, Defender's "Fix" button, Azure Policy remediation) changes resources Terraform manages. `ignore_changes = [security_rule]` resolves it, **at a cost**: Terraform no longer notices *any* rule changes on this NSG, including someone adding `allow-rdp-from-anywhere` back by hand. Checkov can't catch that either, since it only reads code. Compensating controls:

| Layer | Control | When it acts |
|---|---|---|
| Prevent | Azure Policy with **Deny** effect on NSG rules allowing 3389 from `*` (JIT still works: its allow rules use specific IPs) | Blocks the change |
| Detect | Sentinel analytics rule on Azure Activity `securityRules/write` not made by JIT | Minutes |
| Posture | Defender for Cloud management-ports recommendation | Hours |

### Request access and prove it works

Access requested for 1 hour from a single IPv4 address. (JIT doesn't accept IPv6 addresses: the first request using "My IP" failed because the browser reached the portal over IPv6.) JIT added an **allow** rule at priority 100, below its own deny at 4096:

![JIT allow (priority 100, single IP) above JIT deny (4096)](screenshots/13-jit-allow-and-deny.png)

After an hour, the allow rule **removed itself**. Every request is recorded in the Azure Activity log, including the failed IPv6 attempt:

![JIT audit trail](screenshots/14-jit-audit-trail.png)

### The result

```kql
DeviceNetworkEvents
| where DeviceName startswith "vm-lab-01" and LocalPort == 3389
| make-series UniqueIPs = dcount(RemoteIP) default = 0
    on Timestamp from ago(1d) to now() step 1h
| render timechart
```

![Unique scanners per hour: zero after JIT](screenshots/15-attacks-before-after-jit.png)

Scanners were reaching the VM every hour until JIT went on, then **zero**. The NSG now drops their packets before they reach the VM.

`make-series ... default = 0` is used instead of `summarize ... by bin()` because `summarize` skips empty hours entirely, so the chart would simply stop and look like logging broke. **No rows isn't the same as zero.** A `DeviceInfo` check confirmed MDE was still reporting, so the flat line really was the attacks being blocked.

### Harden the storage account

```hcl
https_traffic_only_enabled      = true
min_tls_version                 = "TLS1_2"
allow_nested_items_to_be_public = false
public_network_access_enabled   = false
shared_access_key_enabled       = false

network_rules {
  default_action = "Deny"
}

blob_properties {
  delete_retention_policy           { days = 7 }
  container_delete_retention_policy { days = 7 }
}
```
plus `storage_use_azuread = true` in the provider block.

| Change | Why |
|---|---|
| HTTPS + TLS 1.2 | No data or credentials crossing the network unencrypted. TLS is set explicitly so it's guaranteed and visible in review |
| No nested public access | The classic cloud data leak: one container accidentally made public |
| Public network access off + default deny | Nothing uses this account from the internet, so the internet can't reach it |
| **Shared keys disabled** | Account keys are long-lived credentials with full access, no user identity and no MFA. Disabling them forces Entra ID auth, so every access is tied to a person and goes through Conditional Access. Key-signed SAS tokens stop existing too |
| Soft delete (7 days) | Recovery from accidental deletion or ransomware |

## 6. Checkov after the fixes

**Passed 19, Failed 0, Skipped 7.**

Passed dropped from 29 to 19 because Checkov only runs a check when the thing it checks exists: with no NSG rules in code, the per-port NSG checks don't run. **Judge a scan by its failures and coverage, not its pass count.**

### Documented risk acceptances

Each skip is written inside the resource, with its reason:

```hcl
#checkov:skip=CKV_AZURE_50:Extensions required for Defender for Endpoint (MDE.Windows)
```

| Check | Decision | Reason |
|---|---|---|
| CKV_AZURE_119: NIC has public IP | True positive, compensating control | JIT limits access to one IP, for a limited time, approved via Entra ID + RBAC. Production would use **Azure Bastion** with no public IP |
| CKV_AZURE_50: VM extensions allowed | **Fixing it would break security tooling** | Defender for Endpoint is installed *as an extension* (`MDE.Windows`). Blocking extensions would remove the tool that recorded every attack above |
| CKV_AZURE_151: VM encryption | Low value here | Managed disks are already encrypted at rest (platform-managed keys). Encryption at host also covers temp disk and cache |
| CKV_AZURE_33: queue logging | Not applicable | No queues used; storage logging belongs in diagnostic settings |
| CKV_AZURE_206: replication | Accepted | Availability control; lab data is disposable. **Replication isn't a backup**: it copies deletions and ransomware encryption to the second region too |
| CKV2_AZURE_33: private endpoint | Accepted | Public access fully disabled and nothing uses the account. A private endpoint is the only way in if ever needed (VNet service endpoints need public access enabled) |
| CKV2_AZURE_1: customer-managed key | Accepted | Microsoft-managed keys already encrypt the data. CMK is for when regulation requires key control or you need to destroy data by destroying the key, and it adds key rotation and Key Vault availability risk |

**Why not just make Checkov 100% green?** A skip isn't hiding a finding: the reason sits in the code, is visible in every review and stays in Git history, and Checkov still reports it as skipped. Fixing CKV_AZURE_50 would turn the dashboard green and remove endpoint protection. In an organisation, each of these would also go on the risk register with an owner and a review date.

## 7. Defender for Cloud after the fixes

![Defender recommendations after the fixes](screenshots/16-defender-recommendations-after.png)

- ✅ The **management-ports / JIT recommendation has cleared.**
- ⏳ Storage recommendations reassess on Defender's schedule (up to about 24 hours). Private link stays listed as an accepted risk, and encryption at host matches the Checkov acceptance above: two tools agreeing on the same finding.
- New findings (Azure Backup, missing Windows and .NET updates) come from Defender looking **inside** the running VM, which is something a code scanner can't do. **Code scanning and runtime posture answer different questions.**

## Lessons

1. **Two layers catch different things.** Checkov missed HTTPS; Defender caught it. Defender ignored the RDP rule until a VM existed; Checkov flagged it from day one.
2. **Exposure gets found fast.** Scanners were already arriving in the first hour of monitoring; password spraying, including the real default username, started overnight.
3. **Allow-list, don't block-list.** JIT reduced the attack surface from *whole internet, 24/7* to *one IP, one hour, on request, logged*.
4. **IaC and runtime security tools have to be designed to work together**, or one will undo the other. Every `ignore_changes` is a blind spot that needs a compensating control.
5. **Risk acceptance is a skill.** Write down why, so the next person can disagree with the reasoning rather than wonder whether it was ever considered.

## Operational notes

- **Saved plan files contain secrets.** `terraform plan -out=tfplan` stores input variable values, *including `sensitive` ones*, in readable form. `*tfplan*` is in `.gitignore`, and plan files are deleted after apply.
- **State never goes in Git.** `terraform.tfstate` holds resource secrets in plain text.
- **Label your GUIDs.** Tenant, subscription, object and client IDs all look alike. I pasted an Object ID where a subscription ID belonged; pulling the value from `az account show` avoids that.
- **Deallocate, don't shut down from inside Windows.** A VM stopped from the OS still reserves (and bills for) its compute.

## Files

| File | Purpose | In Git? |
|---|---|---|
| `main.tf` | Resource group, network, NSG, storage, provider config | Yes |
| `vm.tf` | Public IP, NIC, Windows VM | Yes |
| `variables.tf` | `admin_password` (sensitive, no default) | Yes |
| `.terraform.lock.hcl` | Provider versions and checksums (consistency and supply-chain protection) | Yes |
| `terraform.tfstate`, `*tfplan*` | State and saved plans, both contain secrets | **Never** |
