# Phase 2 – Infrastructure as Code (Terraform + Checkov)

> **Status: in progress.** The code in this folder is **deliberately insecure**. It is the "before" half of a before-and-after exercise; the fixed version and full write-up will follow once [Phase 3](../) has scanned the live environment.

## Goal

Build Azure infrastructure from code instead of the portal, then show the same misconfigurations being caught at two stages:

1. **Before deployment** – by scanning the Terraform with **Checkov** (shifting security left)
2. **After deployment** – by **Microsoft Defender for Cloud** watching the live environment (Phase 3)

Then fix everything in code, redeploy, and confirm both tools go green.

## Why infrastructure as code matters for security

- **Reviewable** – changes are visible in `terraform plan` and in Git before anything is built
- **Scannable** – misconfigurations can be caught before they exist
- **Repeatable** – the same code builds the same environment every time
- **Auditable** – Git history records who changed what, and when

## The deliberately insecure baseline

`main.tf` builds a resource group, virtual network, subnet, network security group and storage account, with these problems planted on purpose:

| Planted issue | Setting |
|---|---|
| RDP open to the whole internet | NSG rule allowing TCP 3389 from `*` |
| Unencrypted HTTP allowed to storage | `https_traffic_only_enabled = false` |
| Anonymous public blob access possible | `allow_nested_items_to_be_public = true` |
| Storage reachable from any network | `public_network_access_enabled = true` |

**Why this is safe to deploy in a lab:** no virtual machine sits behind the RDP rule, so nothing is listening, and the storage account holds no data.

## Checkov results (before deployment)

`checkov -d . --compact` → **29 passed, 12 failed**

| Group | Checks | Decision |
|---|---|---|
| Planted issues | CKV_AZURE_9 (RDP from internet), CKV_AZURE_59 (public network access), CKV_AZURE_190 and CKV2_AZURE_47 (anonymous blob access) | Fix |
| Cheap hardening | CKV_AZURE_44 (TLS version), CKV2_AZURE_38 (soft delete), CKV2_AZURE_41 (SAS expiry policy) | Fix |
| Cost or extra infrastructure | CKV_AZURE_206 (geo-replication), CKV2_AZURE_33 (private endpoint), CKV2_AZURE_1 (customer-managed keys) | Accept for the lab, with a documented justification |
| To decide | CKV2_AZURE_40 (shared key auth), CKV_AZURE_33 (queue logging) | Decide during the fix |

### What the scanner got wrong

- **False negative – CKV_AZURE_3 (HTTPS only) passed**, even though HTTPS enforcement is switched off. The check looks for the attribute's old name (`enable_https_traffic_only`); version 4 of the Azure provider renamed it to `https_traffic_only_enabled`, so the scanner most likely never saw the insecure setting. `terraform plan` clearly shows `https_traffic_only_enabled = false`.
- **False positive – CKV_AZURE_44 (TLS version) failed**, but the provider already defaults to TLS 1.2, as the plan shows. Checkov flags it because the value isn't set explicitly.

**Lesson:** a "pass" means the tool didn't find a problem, not that there isn't one. Reading the plan, and having a second layer such as Defender for Cloud, catches what a single scanner misses.

### True positive, low current risk

The RDP finding is valid even though no VM exists yet. It's a latent misconfiguration: the moment someone deploys a VM into that subnet, it's exposed to the internet, and nobody tends to revisit old network rules. Validity and urgency are separate questions.

## Files

| File | Purpose | In Git? |
|---|---|---|
| `main.tf` | The infrastructure definition | Yes |
| `.terraform.lock.hcl` | Pins exact provider versions and checksums (consistency and supply-chain protection) | Yes |
| `terraform.tfstate` | Record of deployed resources – contains secrets such as storage access keys in plain text | **Never** (excluded by `.gitignore`) |
| `.terraform/` | Downloaded provider plugins | No |

## Next

- [ ] Review Defender for Cloud findings on the live environment (Phase 3)
- [ ] Fix the planted issues and cheap hardening in code
- [ ] Record risk acceptances inline in the code with Checkov skip comments
- [ ] Rescan, redeploy, and confirm findings clear in both tools
