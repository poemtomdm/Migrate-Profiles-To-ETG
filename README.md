# Migrate_Profiles_To_ETG.ps1

> Automates the full Apple ADE enrollment profile → Intune Settings Catalog migration pipeline, with static ETG group creation and Intune assignment propagation.

![PowerShell 7.2+](https://img.shields.io/badge/PowerShell-7.2%2B-blue) ![Microsoft Graph](https://img.shields.io/badge/Microsoft%20Graph-beta-green) ![Intune / Apple ADE](https://img.shields.io/badge/Intune-Apple%20ADE-orange)

---

## Overview

Apple ADE classic enrollment profiles (`depIOSEnrollmentProfile` / `depMacOSEnrollmentProfile`) are frozen — new Setup Assistant screens ship exclusively in the newer **Settings Catalog enrollment policies**. This script automates the entire migration pipeline for a single token/profile pair, in one command.

| Feature | Description |
|---|---|
| 🔄 Profile migration | Copies every classic profile field to a new Settings Catalog policy (iOS & macOS), including nested account trees and Setup Assistant screens |
| 👥 ETG group creation | Creates a static Entra ID security group (`<name>-ETG`), mirrors current dynamic group members and parent group memberships |
| 🏷️ Scope tag propagation | Adds the new static group to every RBAC scope tag where the dynamic group was already assigned |
| 📋 Intune assignment swap | Optionally scans all Intune policy types and adds the ETG group alongside the dynamic group on every direct assignment found |
| 📱 Device reassignment | Moves all ADE devices on the token to the new policy, in batches of 40 |
| 🛡️ Safe by default | Full `-WhatIf` support, 403 fallback to app credentials, automatic token renewal, idempotent group creation |

---

## How it works

1. **Resolve the ADE token & classic profile** — looks up the token by display name, then finds the classic profile on that token.
2. **Create the static ETG group** — finds the dynamic Entra ID group, creates `<name>-ETG`, sets the specified service principal as owner, mirrors members and parent group memberships.
3. **Propagate scope tags** — adds the ETG group to every RBAC scope tag where the dynamic group was assigned (falls back to app credentials on 403).
4. **Swap Intune assignments** *(optional, `-SwapIntuneAssignments`)* — scans all Intune policy types and adds the ETG group to every direct assignment where the dynamic group appears. The dynamic group is **kept**.
5. **Build & publish the new Settings Catalog policy** — translates every classic field to its Settings Catalog equivalent, sets the ETG group as enrollment-time device membership target, marks the policy as default on the token.
6. **Reassign devices** — moves all ADE devices to the new policy in batches of 40 with throttle-aware retry.

The assignment swap covers: Device Configurations · Settings Catalog · Compliance Policies · App Config Policies · App Protection Policies (Android/iOS/Windows) · Platform Scripts · Proactive Remediation · Autopilot Profiles · Enrollment Status Page · Applications.

---

## Prerequisites

- PowerShell 7.2+
- Module `Microsoft.Graph.Authentication` (`Install-Module Microsoft.Graph.Authentication`)
- An interactive session **or** an App Registration with the permissions below

### Required Microsoft Graph permissions

| Permission | Reason |
|---|---|
| `DeviceManagementConfiguration.ReadWrite.All` | Read/write Intune configurations and enrollment policies |
| `DeviceManagementApps.ReadWrite.All` | Read/write app assignments and app protection policies |
| `DeviceManagementManagedDevices.ReadWrite.All` | Reassign ADE devices to the new policy |
| `DeviceManagementRBAC.ReadWrite.All` | Update scope tag assignments |
| `DeviceManagementServiceConfig.ReadWrite.All` | Access ADE tokens and enrollment profiles |
| `Group.ReadWrite.All` | Create the static ETG group and manage memberships |
| `GroupMember.ReadWrite.All` | Add and read group members |

> **Note — scope tag writes:** the interactive session may lack `DeviceManagementRBAC.ReadWrite.All` if the account is scoped. Supply `-AppTenantId`, `-AppClientId` and `-AppClientSecret` to enable automatic fallback to app credentials for that step only.

---

## Parameters

| Parameter | Type | Description |
|---|---|---|
| `-TokenName` | String · **Required** | Display name of the ADE enrollment program token |
| `-ProfileName` | String · Required* | Display name of the classic profile to migrate. *Not required with `-DeviceMigrationOnly` |
| `-EtgOwnerSpId` | String · **Required** | Object ID of the service principal to set as owner of the ETG group |
| `-DynamicGroupName` | String | Display name of the existing Entra ID dynamic group. If omitted, ETG group creation is skipped |
| `-NewPolicyName` | String · Required* | Name for the new Settings Catalog policy |
| `-NewFieldDefault` | `Show` \| `Hide` | Default for Setup Assistant screens with no classic equivalent. Default: `Hide` |
| `-SwapIntuneAssignments` | Switch | Add the ETG group to every Intune assignment where the dynamic group appears |
| `-Force` | Switch | Skip all confirmation prompts |
| `-DeviceMigrationOnly` | Switch | Skip policy/group creation — reassign devices only. Requires `-TargetPolicyId` |
| `-TargetPolicyId` | String | ID of the target Settings Catalog policy (used with `-DeviceMigrationOnly`) |
| `-AppTenantId` / `-AppClientId` / `-AppClientSecret` | String | App Registration credentials for 403 fallback. All three or none |
| `-WhatIf` | Switch | Simulate all changes without writing anything |

---

## Usage

```powershell
# Dry run
.\Migrate_Profiles_To_ETG.ps1 `
    -TokenName    'MyToken' `
    -ProfileName  'ADE-DeploymentProfile-iOS-Corp' `
    -EtgOwnerSpId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
    -WhatIf
```

```powershell
# Full migration — ETG group + Intune assignment swap
.\Migrate_Profiles_To_ETG.ps1 `
    -TokenName             'MyToken' `
    -ProfileName           'ADE-DeploymentProfile-iOS-Corp' `
    -EtgOwnerSpId          'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
    -DynamicGroupName      'GRP-ADE-iOS-Corp-Dynamic' `
    -NewPolicyName         'ADE-EnrollmentPolicy-iOS-Corp' `
    -SwapIntuneAssignments `
    -AppTenantId           'contoso.onmicrosoft.com' `
    -AppClientId           'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
    -AppClientSecret       '<secret>'
```

```powershell
# ETG group only — no assignment swap
.\Migrate_Profiles_To_ETG.ps1 `
    -TokenName        'MyToken' `
    -ProfileName      'ADE-DeploymentProfile-iOS-Corp' `
    -EtgOwnerSpId     'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
    -DynamicGroupName 'GRP-ADE-iOS-Corp-Dynamic' `
    -NewPolicyName    'ADE-EnrollmentPolicy-iOS-Corp'
```

```powershell
# Device reassignment only (no group or policy creation)
.\Migrate_Profiles_To_ETG.ps1 `
    -TokenName           'MyToken' `
    -EtgOwnerSpId        'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
    -DeviceMigrationOnly `
    -TargetPolicyId      '<policy-guid>'
```

---

## Notes & known limitations

- Support only iOS/iPadOS enrollment profiles migration. macOS and Android are coming later.
- Processes **one token / one profile per run** — loop over it for bulk migrations.
- Setup Assistant screens with no classic equivalent are set to `-NewFieldDefault`. Review the "Not migrated" summary printed at the end of each run.
- macOS `adminAccountPassword` is never returned by Graph — set it manually in the portal after migration.
- `-SwapIntuneAssignments` **adds** the ETG group; it does not remove the dynamic group. The dynamic group continues to work in parallel until the static group is confirmed correct.
- Device reassignment is sent in batches of 40 (Graph API limit).
- A 20-second wait is inserted before setting the enrollment-time device membership target, to allow Entra replication of the newly created group.
- **Store app credentials outside the script** — use environment variables, a Key Vault reference, or PowerShell's SecretManagement module.

---

*Requires PowerShell 7.2 · Microsoft.Graph.Authentication · Microsoft Graph API (beta)*
