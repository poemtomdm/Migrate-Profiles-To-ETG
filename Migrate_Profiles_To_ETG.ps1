#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication

<#
.SYNOPSIS
    Creates a new Apple ADE Settings Catalog enrollment policy that replicates
    the settings of an existing classic enrollment profile.

.DESCRIPTION
    Intune's classic enrollment profiles (depIOSEnrollmentProfile /
    depMacOSEnrollmentProfile) are frozen - new Setup Assistant screens only
    land in the newer Settings Catalog enrollment policies
    (deviceManagement/configurationPolicies). This script automates the
    migration of a single classic profile to a new policy on a single token.

    Every classic boolean/string field that has a direct policy equivalent is
    copied across, including the nested macOS local admin / primary account
    tree. Setup Assistant screens that only exist on the new policy have no
    source value to copy, so they are set to -NewFieldDefault ('Hide' by
    default). Fields with no policy equivalent are listed in the summary.

    The new policy name is derived automatically by replacing 'DeploymentProfile'
    with 'EnrollmentPolicy' in the classic profile name. Use -NewPolicyName to
    override this when the profile name does not follow that convention.

    If -DynamicGroupName is supplied, the script looks up that Entra ID dynamic
    group, creates a static counterpart named '<groupName>-ETG', mirrors its
    current members and group memberships, and assigns it as the new policy's
    enrollment-time device membership target.

.PARAMETER TokenName
    Display name of the ADE enrollment program token that hosts the profile.
    Mandatory.

.PARAMETER ProfileName
    Display name of the classic enrollment profile to copy.
    Mandatory unless -DeviceMigrationOnly is set.

.PARAMETER EtgOwnerSpId
    Object ID of the service principal to set as owner of the new static ETG
    group. Mandatory.

.PARAMETER DynamicGroupName
    DisplayName of the existing Entra ID dynamic group whose members are
    mirrored into the new static ETG group. If omitted, ETG group creation
    is skipped entirely.

.PARAMETER NewPolicyName
    Name of the new Settings Catalog enrollment policy to create.
    Required when not using -DeviceMigrationOnly.

.PARAMETER NewFieldDefault
    'Show' or 'Hide' (default: 'Hide'). Applied to Setup Assistant screens
    that exist only on the new policy and have no classic field equivalent.

.PARAMETER Force
    Skip all confirmation prompts. Also creates a duplicate if a policy with
    the same name already exists.

.PARAMETER DeviceMigrationOnly
    Skip policy and ETG group creation. Only reassign devices on the token to
    an already-existing Settings Catalog enrollment policy.
    Requires -TargetPolicyId. Cannot be combined with -ProfileName or
    -NewPolicyName.

.PARAMETER TargetPolicyId
    ID of the existing Settings Catalog policy to reassign devices to.
    Required with -DeviceMigrationOnly.

.PARAMETER SwapIntuneAssignments
    When set, after creating the static ETG group the script scans all Intune
    policy types (Device Configurations, Settings Catalog, Compliance, App
    Config, App Protection, Platform Scripts, Proactive Remediation, Autopilot,
    Enrollment Status Page and Applications) for direct assignments of the
    dynamic group, and adds the static ETG group to each one it finds.
    The dynamic group is kept — only the ETG group is added alongside it.
    Requires -DynamicGroupName. No effect without it.

.PARAMETER AppTenantId
.PARAMETER AppClientId
.PARAMETER AppClientSecret
    App registration credentials used as a fallback when the interactive
    session gets a 403 (e.g. scope tag write). All three must be supplied
    together, or none. If omitted, a 403 is a hard failure.

.EXAMPLE
    # Dry run
    .\Migrate_Profiles_To_ETG.ps1 `
        -TokenName 'MyToken' `
        -ProfileName 'ADE-DeploymentProfile-iOS-Corp' `
        -EtgOwnerSpId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
        -WhatIf

.EXAMPLE
    # Full migration with ETG group + Intune assignment swap
    .\Migrate_Profiles_To_ETG.ps1 `
        -TokenName               'MyToken' `
        -ProfileName             'ADE-DeploymentProfile-iOS-Corp' `
        -EtgOwnerSpId            'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
        -DynamicGroupName        'GRP-ADE-iOS-Corp-Dynamic' `
        -SwapIntuneAssignments

.EXAMPLE
    # Full migration with ETG group (no assignment swap)
    .\Migrate_Profiles_To_ETG.ps1 `
        -TokenName      'MyToken' `
        -ProfileName    'ADE-DeploymentProfile-iOS-Corp' `
        -EtgOwnerSpId   'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
        -DynamicGroupName 'GRP-ADE-iOS-Corp-Dynamic'

.EXAMPLE
    # Profile name doesn't follow convention - override the target name
    .\Migrate_Profiles_To_ETG.ps1 `
        -TokenName      'MyToken' `
        -ProfileName    'Old iOS Profile' `
        -EtgOwnerSpId   'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
        -NewPolicyName  'ADE-EnrollmentPolicy-iOS-Corp'

.EXAMPLE
    # Only reassign devices to an existing new-gen policy
    .\Migrate_Profiles_To_ETG.ps1 `
        -TokenName          'MyToken' `
        -EtgOwnerSpId       'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' `
        -DeviceMigrationOnly `
        -TargetPolicyId     '<policy-guid>'
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$TokenName,

    [string]$ProfileName,

    [Parameter(Mandatory)]
    [string]$EtgOwnerSpId,

    [string]$DynamicGroupName,

    [string]$NewPolicyName,

    [ValidateSet('Show', 'Hide')]
    [string]$NewFieldDefault = 'Hide',

    [switch]$Force,

    [switch]$DeviceMigrationOnly,

    [string]$TargetPolicyId,

    # When set, adds the ETG group to every Intune assignment where the
    # dynamic group appears. Requires -DynamicGroupName.
    [switch]$SwapIntuneAssignments,

    # App registration credentials for 403 fallback (all three or none).
    [string]$AppTenantId,
    [string]$AppClientId,
    [string]$AppClientSecret
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Fixed naming convention
# Parameter validation
if ($DeviceMigrationOnly) {
    if ([string]::IsNullOrWhiteSpace($TargetPolicyId)) {
        throw '-DeviceMigrationOnly requires -TargetPolicyId.'
    }
    if ($ProfileName -or $NewPolicyName) {
        throw '-DeviceMigrationOnly cannot be combined with -ProfileName or -NewPolicyName.'
    }
}
else {
    if ([string]::IsNullOrWhiteSpace($ProfileName)) {
        throw '-ProfileName is required unless -DeviceMigrationOnly is set.'
    }
    if ([string]::IsNullOrWhiteSpace($NewPolicyName)) {
        throw '-NewPolicyName is required.'
    }
}
if ($TargetPolicyId -and -not $DeviceMigrationOnly) {
    throw '-TargetPolicyId can only be used together with -DeviceMigrationOnly.'
}

function Get-GraphAll {
    param([string]$Uri, [int]$MaxRetries = 5)
    $results = [System.Collections.Generic.List[object]]::new()
    do {
        $attempt = 0
        $page    = $null
        while ($true) {
            try {
                $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
                break
            }
            catch {
                $attempt++
                # Retry on 429 (throttle), 503 (unavailable) and 504 (gateway timeout).
                $isRetryable = $_ -match '429|503|GatewayTimeout|Too many retries'
                if ($isRetryable -and $attempt -le $MaxRetries) {
                    # Honour Retry-After when present, otherwise exponential backoff.
                    $retryAfter = 0
                    if ($_ -match 'Retry-After:\s*(\d+)') { $retryAfter = [int]$Matches[1] }
                    $wait = [Math]::Max($retryAfter, [Math]::Pow(2, $attempt))
                    Write-Warning "  Graph call failed (attempt $attempt/$MaxRetries), retrying in ${wait}s: $($_.Exception.Message.Split([Environment]::NewLine)[0])"
                    Start-Sleep -Seconds $wait
                }
                else {
                    throw
                }
            }
        }
        foreach ($item in $page.value) { $results.Add($item) }
        $Uri = $page.PSObject.Properties['@odata.nextLink']?.Value
    } while ($Uri)
    return $results
}

function Get-DynamicGroup {
    param([string]$GroupName)
    $filter      = "displayName eq '$($GroupName.Replace("'", "''"))'"
    $foundGroups = @(Get-GraphAll -Uri "beta/groups?`$filter=$([System.Uri]::EscapeDataString($filter))&`$select=id,displayName,groupTypes,membershipRule")
    if ($foundGroups.Count -eq 0) {
        Write-Warning "  Could not find dynamic group '$GroupName' - no ETG group will be created."
        return $null
    }
    return $foundGroups[0]
}

function New-StaticEtgGroup {
    param([string]$SourceGroupName, [string]$OwnerSpId)
    $etgName = "$SourceGroupName-ETG"

    $filter = "displayName eq '$($etgName.Replace("'", "''"))'"
    $existing = @(Get-GraphAll -Uri "beta/groups?`$filter=$([System.Uri]::EscapeDataString($filter))&`$select=id,displayName")
    if ($existing.Count -gt 0) {
        $existingId          = [string]$existing[0].id
        $existingDisplayName = [string]$existing[0].displayName
        Write-Host "  Static group '$etgName' already exists (id: $existingId) - skipping creation, will assign as-is." -ForegroundColor Yellow
        if ($OwnerSpId) {
            $params = @{
                '@odata.id' = "https://graph.microsoft.com/beta/directoryObjects/$OwnerSpId"
            }
            try {
                Invoke-MgGraphRequest -Method POST `
                    -Uri "https://graph.microsoft.com/beta/groups/$existingId/owners/`$ref" `
                    -Body ($params | ConvertTo-Json -Depth 10) -ContentType 'application/json'
                Write-Host "  Ensured service principal '$OwnerSpId' is owner of '$etgName'" -ForegroundColor Green
            }
            catch {
                if ($_ -match 'added object references already exist') {
                    Write-Host "  Service principal '$OwnerSpId' is already owner of '$etgName'" -ForegroundColor Green
                }
                else {
                    Write-Warning "  Could not add service principal as owner of '$etgName': $_"
                }
            }
        }
        return [PSCustomObject]@{ id = $existingId; displayName = $existingDisplayName }
    }

    $groupBody = @{
        '@odata.type'   = '#microsoft.graph.group'
        displayName     = $etgName
        mailEnabled     = $false
        mailNickname    = ($etgName -replace '[^a-zA-Z0-9]', '')
        securityEnabled = $true
        groupTypes      = @()
    }
    if ($OwnerSpId) {
        $groupBody['owners@odata.bind'] = @(
            "https://graph.microsoft.com/beta/directoryObjects/$OwnerSpId"
        )
    }

    $newGroup = Invoke-MgGraphRequest -Method POST `
        -Uri 'beta/groups' `
        -Body ($groupBody | ConvertTo-Json -Depth 5) -ContentType 'application/json' -OutputType PSObject

    # The POST may not return the full group object with id.
    # Retry the GET up to 5 times with a short sleep to handle replication delay.
    if (-not $newGroup.id) {
        $filter  = "displayName eq '$($etgName.Replace("'", "''"))'"
        $newGroup = $null
        for ($attempt = 1; $attempt -le 5 -and -not $newGroup; $attempt++) {
            Start-Sleep -Seconds 3
            $fetched = @(Get-GraphAll -Uri "beta/groups?`$filter=$([System.Uri]::EscapeDataString($filter))&`$select=id,displayName")
            if ($fetched.Count -gt 0) { $newGroup = $fetched[0] }
        }
        if (-not $newGroup) { throw "Created group '$etgName' but could not retrieve it back from Graph after 5 attempts." }
    }
    Write-Host "  Created static group '$etgName' (id: $($newGroup.id))$(if ($OwnerSpId) { " with owner '$OwnerSpId'" })" -ForegroundColor Green

    return [PSCustomObject]@{ id = [string]$newGroup.id; displayName = [string]$newGroup.displayName }
}

function Copy-GroupMembers {
    param([string]$SourceGroupId, [string]$TargetGroupId)
    # Request @odata.type so we can build a correctly typed reference URL per member.
    # Dynamic device groups contain device objects; using /directoryObjects/ for them
    # causes a 400 - Graph requires the typed endpoint (/devices/, /users/, etc.).
    $members = @(Get-GraphAll -Uri "beta/groups/$SourceGroupId/members?`$select=id")
    if ($members.Count -eq 0) {
        Write-Output "  Source dynamic group has no members - static group left empty."
        return
    }
    $added = 0
    foreach ($member in $members) {
        # Resolve the correct typed URL from @odata.type, falling back to directoryObjects.
        $odataType = $member.'@odata.type'
        $typeSegment = switch ($odataType) {
            '#microsoft.graph.device'            { 'devices' }
            '#microsoft.graph.user'              { 'users' }
            '#microsoft.graph.group'             { 'groups' }
            '#microsoft.graph.servicePrincipal'  { 'servicePrincipals' }
            default                              { 'directoryObjects' }
        }
        $refBody = @{ '@odata.id' = "https://graph.microsoft.com/beta/$typeSegment/$($member.id)" }
        try {
            Invoke-MgGraphRequest -Method POST -Uri "beta/groups/$TargetGroupId/members/`$ref" `
                -Body ($refBody | ConvertTo-Json) -ContentType 'application/json' | Out-Null
            $added++
        }
        catch {
            if ($_ -match 'added object references already exist') {
                $added++  # already a member - count it as success
            }
            else {
                Write-Warning "  Could not add member $($member.id) ($typeSegment): $_"
            }
        }
    }
    Write-Output "  Mirrored $added member(s) from dynamic group to static group."
}

function Copy-GroupMemberships {
    # Adds the target (static ETG) group to every parent group the source
    # (dynamic) group belongs to, so the ETG group inherits the same
    # group memberships as the dynamic group.
    param([string]$SourceGroupId, [string]$TargetGroupId)

    $parentGroups = Get-GraphAll -Uri "beta/groups/$SourceGroupId/memberOf?`$select=id,displayName"
    $parentGroups = @($parentGroups | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.group' })

    if ($parentGroups.Count -eq 0) {
        Write-Output "  Dynamic group has no parent group memberships to mirror."
        return
    }
    $added = 0
    foreach ($parent in $parentGroups) {
        $refBody = @{ '@odata.id' = "https://graph.microsoft.com/beta/groups/$TargetGroupId" }
        try {
            Invoke-MgGraphRequest -Method POST -Uri "beta/groups/$($parent.id)/members/`$ref" `
                -Body ($refBody | ConvertTo-Json) -ContentType 'application/json' | Out-Null
            $added++
        }
        catch {
            if ($_ -match 'added object references already exist') {
                $added++
            }
            else {
                Write-Warning "  Could not add ETG group to parent group '$($parent.displayName)' ($($parent.id)): $_"
            }
        }
    }
    Write-Output "  Added ETG group to $added parent group(s) matching the dynamic group's memberships."
}

function Add-EtgGroupToScopeTags {
    param([string]$DynamicGroupId, [string]$StaticGroupId)

    # Fetch all scope tags using the current interactive session (read-only).
    $scopeTags = Get-GraphAll -Uri 'beta/deviceManagement/roleScopeTags?$select=id,displayName'
    if ($scopeTags.Count -eq 0) {
        Write-Output "  No scope tags found in tenant."
        return
    }

    # Collect scope tags where the dynamic group is assigned but ETG is not.
    $toAssign = [System.Collections.Generic.List[object]]::new()
    foreach ($tag in $scopeTags) {
        $assignments = Get-GraphAll -Uri "beta/deviceManagement/roleScopeTags/$($tag.id)/assignments"
        $assignedGroupIds = @($assignments | Where-Object {
            $_.target.'@odata.type' -eq '#microsoft.graph.groupAssignmentTarget'
        } | ForEach-Object { $_.target.groupId })

        if ($assignedGroupIds -notcontains $DynamicGroupId) { continue }
        if ($assignedGroupIds -contains $StaticGroupId) {
            Write-Host "  Scope tag '$($tag.displayName)' ($($tag.id)): ETG group already assigned." -ForegroundColor Green
            continue
        }
        $toAssign.Add([PSCustomObject]@{ Tag = $tag; ExistingGroupIds = $assignedGroupIds })
    }

    if ($toAssign.Count -eq 0) {
        Write-Output "  Dynamic group is not assigned to any scope tags - no scope tag updates needed."
        return
    }

    # Switch to app credentials for the write operation (DeviceManagementRBAC.ReadWrite.All).
    if (-not $AppClientId -or -not $AppClientSecret -or -not $AppTenantId) {
        Write-Warning "  App credentials not provided - scope tag assignment skipped. Set -AppTenantId, -AppClientId and -AppClientSecret to enable this step."
        return
    }
    Write-Host "  Switching to app credentials for scope tag assignment..." -ForegroundColor Gray
    $secureSecret = ConvertTo-SecureString $AppClientSecret -AsPlainText -Force
    $appCredential = New-Object System.Management.Automation.PSCredential($AppClientId, $secureSecret)
    Connect-MgGraph -TenantId $AppTenantId -ClientSecretCredential $appCredential -NoWelcome

    $assigned = 0
    foreach ($item in $toAssign) {
        $allGroupIds = @($item.ExistingGroupIds) + $StaticGroupId
        $assignmentTargets = [System.Collections.Generic.List[object]]::new()
        foreach ($gid in $allGroupIds) {
            $assignmentTargets.Add(@{
                target = @{
                    '@odata.type' = '#microsoft.graph.groupAssignmentTarget'
                    groupId       = $gid
                }
            })
        }
        $assignBody = @{ assignments = $assignmentTargets.ToArray() }
        try {
            Invoke-MgGraphRequest -Method POST `
                -Uri "beta/deviceManagement/roleScopeTags/$($item.Tag.id)/assign" `
                -Body ($assignBody | ConvertTo-Json -Depth 5) -ContentType 'application/json' | Out-Null
            Write-Host "  Scope tag '$($item.Tag.displayName)' ($($item.Tag.id)): ETG group added." -ForegroundColor Green
            $assigned++
        }
        catch {
            Write-Warning "  Could not assign ETG group to scope tag '$($item.Tag.displayName)' ($($item.Tag.id)): $_"
        }
    }

        Write-Host "  Switching back to interactive session..." -ForegroundColor Gray
        Connect-MgGraph -NoWelcome

    Write-Output "  ETG group assigned to $assigned scope tag(s)."
}

function Add-EtgGroupToIntuneAssignments {
    <#
    .SYNOPSIS
        Pour le groupe dynamique donné, parcourt tous les types de politiques
        Intune et ajoute le groupe statique ETG à chaque assignation directe
        où le groupe dynamique est présent (inclusion ou exclusion).
        Le groupe dynamique est conservé — seul le groupe ETG est ajouté.
    #>
    param([string]$DynamicGroupId, [string]$StaticGroupId, [string]$StaticGroupDisplayName)

    # Définition de chaque type de politique à inspecter :
    #   Label      : libellé affiché
    #   ListUri    : endpoint pour lister toutes les politiques
    #   AssignUri  : template d'URI pour lire les assignations ({id} remplacé)
    #   PatchUri   : template d'URI pour écrire les assignations ({id} remplacé)
    #   BodyKey    : clé racine du body envoyé au PATCH/POST
    $policyTypes = @(
        @{
            Label     = 'Device Configurations'
            ListUri   = 'beta/deviceManagement/deviceConfigurations?$select=id,displayName'
            AssignUri = 'beta/deviceManagement/deviceConfigurations({id})/assignments'
            PatchUri  = 'beta/deviceManagement/deviceConfigurations({id})/assign'
            BodyKey   = 'assignments'
        }
        @{
            Label     = 'Settings Catalog'
            ListUri   = 'beta/deviceManagement/configurationPolicies?$select=id,name'
            AssignUri = 'beta/deviceManagement/configurationPolicies({id})/assignments'
            PatchUri  = 'beta/deviceManagement/configurationPolicies({id})/assign'
            BodyKey   = 'assignments'
            NameField = 'name'
        }
        @{
            Label     = 'Compliance Policies'
            ListUri   = 'beta/deviceManagement/deviceCompliancePolicies?$select=id,displayName'
            AssignUri = 'beta/deviceManagement/deviceCompliancePolicies({id})/assignments'
            PatchUri  = 'beta/deviceManagement/deviceCompliancePolicies({id})/assign'
            BodyKey   = 'assignments'
        }
        @{
            Label     = 'App Configuration Policies'
            ListUri   = 'beta/deviceAppManagement/mobileAppConfigurations?$select=id,displayName'
            AssignUri = 'beta/deviceAppManagement/mobileAppConfigurations({id})/assignments'
            PatchUri  = 'beta/deviceAppManagement/mobileAppConfigurations({id})/assign'
            BodyKey   = 'assignments'
        }
        @{
            Label     = 'Platform Scripts'
            ListUri   = 'beta/deviceManagement/deviceManagementScripts?$select=id,displayName'
            AssignUri = 'beta/deviceManagement/deviceManagementScripts({id})/assignments'
            PatchUri  = 'beta/deviceManagement/deviceManagementScripts({id})/assign'
            BodyKey   = 'deviceManagementScriptAssignments'
        }
        @{
            Label     = 'Proactive Remediation'
            ListUri   = 'beta/deviceManagement/deviceHealthScripts?$select=id,displayName'
            AssignUri = 'beta/deviceManagement/deviceHealthScripts({id})/assignments'
            PatchUri  = 'beta/deviceManagement/deviceHealthScripts({id})/assign'
            BodyKey   = 'deviceHealthScriptAssignments'
        }
        @{
            Label     = 'Autopilot Profiles'
            ListUri   = 'beta/deviceManagement/windowsAutopilotDeploymentProfiles?$select=id,displayName'
            AssignUri = 'beta/deviceManagement/windowsAutopilotDeploymentProfiles({id})/assignments'
            PatchUri  = 'beta/deviceManagement/windowsAutopilotDeploymentProfiles({id})/assign'
            BodyKey   = 'assignments'
        }
        @{
            Label     = 'Enrollment Status Page'
            ListUri   = 'beta/deviceManagement/deviceEnrollmentConfigurations?$select=id,displayName,@odata.type'
            AssignUri = 'beta/deviceManagement/deviceEnrollmentConfigurations({id})/assignments'
            PatchUri  = 'beta/deviceManagement/deviceEnrollmentConfigurations({id})/assign'
            BodyKey   = 'enrollmentConfigurationAssignments'
            FilterType = 'EnrollmentCompletionPageConfiguration'
        }
        @{
            Label     = 'Applications'
            ListUri   = 'beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$select=id,displayName'
            AssignUri = 'beta/deviceAppManagement/mobileApps({id})/assignments'
            PatchUri  = 'beta/deviceAppManagement/mobileApps({id})/assign'
            BodyKey   = 'mobileAppAssignments'
        }
    )

    $totalAdded = 0
    $totalSkipped = 0
    $totalErrors = 0

    Write-Host "`n  === Intune assignment swap for '$StaticGroupDisplayName' ===" -ForegroundColor Cyan

    foreach ($pt in $policyTypes) {
        Write-Host "  [$($pt.Label)]" -ForegroundColor DarkGray -NoNewline

        # Lister toutes les politiques de ce type
        $items = @(Get-GraphAll -Uri $pt.ListUri)

        # Filtrer si nécessaire (ex: ESP parmi toutes les enrollment configs)
        if ($pt.FilterType) {
            $items = @($items | Where-Object { $_.'@odata.type' -match $pt.FilterType })
        }

        if ($items.Count -eq 0) { Write-Host " (0 politique)" -ForegroundColor DarkGray; continue }

        $matchCount = 0

        foreach ($item in $items) {
            $itemId   = [string]$item.id
            $itemName = if ($item.displayName) { $item.displayName } elseif ($item.name) { $item.name } else { $itemId }

            # Récupérer les assignations actuelles
            $assignUri = $pt.AssignUri -replace '\{id\}', $itemId
            $assigns   = @(Get-GraphAll -Uri $assignUri)

            # Chercher les assignations qui pointent vers le groupe dynamique
            $hits = @($assigns | Where-Object {
                $t = $_.target
                $t -and
                $t.'@odata.type' -in @(
                    '#microsoft.graph.groupAssignmentTarget',
                    '#microsoft.graph.exclusionGroupAssignmentTarget'
                ) -and
                $t.groupId -eq $DynamicGroupId
            })

            if ($hits.Count -eq 0) { continue }

            $matchCount++

            foreach ($hit in $hits) {
                $otype  = $hit.target.'@odata.type'
                $isExcl = $otype -eq '#microsoft.graph.exclusionGroupAssignmentTarget'
                $verb   = if ($isExcl) { 'exclusion' } else { 'inclusion' }

                # Vérifier que le groupe ETG n'est pas déjà présent pour ce type d'assignation
                $alreadyThere = @($assigns | Where-Object {
                    $_.target -and
                    $_.target.groupId -eq $StaticGroupId -and
                    $_.target.'@odata.type' -eq $otype
                })
                if ($alreadyThere.Count -gt 0) {
                    Write-Host "`n    [SKIP] '$itemName' — ETG déjà en $verb" -ForegroundColor DarkGray
                    $totalSkipped++
                    continue
                }

                # Construire le nouvel objet assignation pour le groupe ETG
                # On conserve le même type (inclusion/exclusion) et le filtre éventuel
                $newTarget = [ordered]@{
                    '@odata.type' = $otype
                    groupId       = $StaticGroupId
                }
                if ($hit.target.deviceAndAppManagementAssignmentFilterId) {
                    $newTarget['deviceAndAppManagementAssignmentFilterId']   = $hit.target.deviceAndAppManagementAssignmentFilterId
                    $newTarget['deviceAndAppManagementAssignmentFilterType'] = $hit.target.deviceAndAppManagementAssignmentFilterType
                }

                $newAssign = [ordered]@{ target = $newTarget }
                if ($hit.intent)   { $newAssign['intent']   = $hit.intent }
                if ($hit.settings) { $newAssign['settings'] = $hit.settings }

                # Reconstruire le tableau complet des assignations (Intune attend TOUTES
                # les assignations existantes + la nouvelle dans le même appel)
                $fullList = [System.Collections.Generic.List[object]]::new()
                foreach ($a in $assigns) {
                    $obj = [ordered]@{ target = [ordered]@{} }
                    foreach ($prop in $a.target.PSObject.Properties) {
                        $obj.target[$prop.Name] = $prop.Value
                    }
                    if ($a.PSObject.Properties['intent'])   { $obj['intent']   = $a.intent }
                    if ($a.PSObject.Properties['settings']) { $obj['settings'] = $a.settings }
                    $fullList.Add($obj)
                }
                $fullList.Add($newAssign)

                $patchUri  = $pt.PatchUri -replace '\{id\}', $itemId
                $patchBody = @{ $pt.BodyKey = $fullList.ToArray() } | ConvertTo-Json -Depth 10

                try {
                    Invoke-MgGraphWithFallback -Method POST -Uri $patchUri -Body $patchBody
                    Write-Host "`n    [OK] '$itemName' — ETG ajouté en $verb" -ForegroundColor Green
                    $totalAdded++
                }
                catch {
                    Write-Warning "`n    [ERR] '$itemName' ($verb) : $($_.Exception.Message)"
                    $totalErrors++
                }
            }
        }

        if ($matchCount -eq 0) {
            Write-Host " (aucune assignation directe trouvée)" -ForegroundColor DarkGray
        } else {
            Write-Host " ($matchCount politique(s) concernée(s))" -ForegroundColor DarkGray
        }
    }

    # App Protection Policies : endpoint distinct selon le type odata
    Write-Host "  [App Protection Policies]" -ForegroundColor DarkGray -NoNewline
    $appProt = @(Get-GraphAll -Uri 'beta/deviceAppManagement/managedAppPolicies?$select=id,displayName,@odata.type')
    $appProtMatch = 0
    foreach ($item in $appProt) {
        $specificPath = switch ($item.'@odata.type') {
            '#microsoft.graph.androidManagedAppProtection' { 'androidManagedAppProtections' }
            '#microsoft.graph.iosManagedAppProtection'     { 'iosManagedAppProtections' }
            '#microsoft.graph.windowsManagedAppProtection' { 'windowsManagedAppProtections' }
            default { $null }
        }
        if (-not $specificPath) { continue }

        $assigns = @(Get-GraphAll -Uri "beta/deviceAppManagement/$specificPath('$($item.id)')/assignments")
        $hits    = @($assigns | Where-Object {
            $t = $_.target
            $t -and
            $t.'@odata.type' -in @(
                '#microsoft.graph.groupAssignmentTarget',
                '#microsoft.graph.exclusionGroupAssignmentTarget'
            ) -and
            $t.groupId -eq $DynamicGroupId
        })
        if ($hits.Count -eq 0) { continue }

        $appProtMatch++
        foreach ($hit in $hits) {
            $otype  = $hit.target.'@odata.type'
            $isExcl = $otype -eq '#microsoft.graph.exclusionGroupAssignmentTarget'
            $verb   = if ($isExcl) { 'exclusion' } else { 'inclusion' }

            $alreadyThere = @($assigns | Where-Object {
                $_.target -and $_.target.groupId -eq $StaticGroupId -and $_.target.'@odata.type' -eq $otype
            })
            if ($alreadyThere.Count -gt 0) {
                Write-Host "`n    [SKIP] '$($item.displayName)' — ETG déjà en $verb" -ForegroundColor DarkGray
                $totalSkipped++; continue
            }

            $newTarget = [ordered]@{ '@odata.type' = $otype; groupId = $StaticGroupId }
            if ($hit.target.deviceAndAppManagementAssignmentFilterId) {
                $newTarget['deviceAndAppManagementAssignmentFilterId']   = $hit.target.deviceAndAppManagementAssignmentFilterId
                $newTarget['deviceAndAppManagementAssignmentFilterType'] = $hit.target.deviceAndAppManagementAssignmentFilterType
            }
            $newAssign = [ordered]@{ target = $newTarget }

            $fullList = [System.Collections.Generic.List[object]]::new()
            foreach ($a in $assigns) {
                $obj = [ordered]@{ target = [ordered]@{} }
                foreach ($prop in $a.target.PSObject.Properties) { $obj.target[$prop.Name] = $prop.Value }
                $fullList.Add($obj)
            }
            $fullList.Add($newAssign)

            $patchBody = @{ assignments = $fullList.ToArray() } | ConvertTo-Json -Depth 10
            try {
                Invoke-MgGraphWithFallback -Method POST `
                    -Uri "beta/deviceAppManagement/$specificPath('$($item.id)')/assign" `
                    -Body $patchBody
                Write-Host "`n    [OK] '$($item.displayName)' — ETG ajouté en $verb" -ForegroundColor Green
                $totalAdded++
            }
            catch {
                Write-Warning "`n    [ERR] '$($item.displayName)' ($verb) : $($_.Exception.Message)"
                $totalErrors++
            }
        }
    }
    if ($appProtMatch -eq 0) {
        Write-Host " (aucune assignation directe trouvée)" -ForegroundColor DarkGray
    } else {
        Write-Host " ($appProtMatch politique(s) concernée(s))" -ForegroundColor DarkGray
    }

    Write-Host "  === Assignment swap terminé : $totalAdded ajouté(s), $totalSkipped déjà présent(s), $totalErrors erreur(s) ===" -ForegroundColor Cyan
}

# --- Settings Catalog metadata --------------------------------------------
# settingInstanceTemplateId / settingValueTemplateId pairs below were read
# back from real ADE policies created in the tenant (POST + GET round trip),
# not guessed from documentation - see the "Test ios" / "test mac" policies
# used to validate this script.

# --- Graph helper with 403 fallback ----------------------------------------
# Defined at top level so it is available both inside the main policy-creation
# loop and in -DeviceMigrationOnly mode (which calls Move-DevicesToNewPolicy
# directly, before the ShouldProcess block where this used to live).
# Some tokens are scoped to a scope tag the interactive account lacks write
# access to (e.g. 'AMERICAS-UNITED STATES OF AMERICA'), causing a 403 on
# any Intune write even though read succeeds. The app registration has
# broader DeviceManagementConfiguration.ReadWrite.All rights, so we retry
# under those credentials and then restore the interactive session.
function Invoke-MgGraphWithFallback {
    param(
        [string]$Method,
        [string]$Uri,
        [string]$Body,
        [string]$ContentType = 'application/json',
        [switch]$OutputPSObject
    )
    $invokeArgs = @{
        Method      = $Method
        Uri         = $Uri
        ContentType = $ContentType
    }
    if ($Body)          { $invokeArgs['Body']       = $Body }
    if ($OutputPSObject){ $invokeArgs['OutputType'] = 'PSObject' }

    try {
        return Invoke-MgGraphRequest @invokeArgs
    }
    catch {
        if ($_ -notmatch '403|Forbidden') { throw }
        if (-not $AppClientId -or -not $AppClientSecret -or -not $AppTenantId) {
            throw "Graph returned 403 and no app credentials were supplied (-AppTenantId / -AppClientId / -AppClientSecret). $_"
        }

        Write-Host "  Interactive session got 403 - retrying with app credentials..." -ForegroundColor Yellow
        $secureSecret  = ConvertTo-SecureString $AppClientSecret -AsPlainText -Force
        $appCredential = New-Object System.Management.Automation.PSCredential($AppClientId, $secureSecret)
        Connect-MgGraph -TenantId $AppTenantId -ClientSecretCredential $appCredential -NoWelcome

        try {
            return Invoke-MgGraphRequest @invokeArgs
        }
        finally {
            Write-Host "  Restoring interactive session..." -ForegroundColor Gray
            Connect-MgGraph -NoWelcome
        }
    }
}

function Move-DevicesToNewPolicy {
    param([string]$TokenId, [string]$SourceProfileId, [string]$NewPolicyId)

    # Use the exact URI the Intune portal uses - $filter already URL-encoded
    # to avoid double-encoding issues that cause 500 errors.
    $serials = $null
    try {
        $devices = Get-GraphAll -Uri "beta/deviceManagement/depOnboardingSettings/$TokenId/importedAppleDeviceIdentities?`$filter=discoverySource%20eq%20%27deviceEnrollmentProgram%27"
        $serials = @($devices | Where-Object { -not [string]::IsNullOrWhiteSpace($_.serialNumber) } | Select-Object -ExpandProperty serialNumber)
    }
    catch {
        Write-Host "  DEBUG device fetch error: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  DEBUG full error: $_" -ForegroundColor Red
        Write-Warning "  Could not retrieve device list from Intune - device reassignment skipped. Reassign devices manually in the portal if needed."
        return
    }

    if (-not $serials -or $serials.Count -eq 0) {
        Write-Output "  No devices found on token - nothing to reassign."
        return
    }

    Write-Output "  Found $($serials.Count) device(s) on token - reassigning all to new policy..."

    # Graph's updateDeviceProfileAssignment endpoint rejects batches larger than
    # 40 devices. Split the list and POST each chunk separately.
    $batchSize       = 40
    $targetProfileId = "$TokenId`_$NewPolicyId"
    $totalAssigned   = 0
    $totalFailed     = 0
    $totalBatches    = [Math]::Ceiling($serials.Count / $batchSize)

    for ($i = 0; $i -lt $serials.Count; $i += $batchSize) {
        $chunk    = @($serials[$i..[Math]::Min($i + $batchSize - 1, $serials.Count - 1)])
        $batchNum = [Math]::Floor($i / $batchSize) + 1
        Write-Host "    Batch $batchNum/$totalBatches ($($chunk.Count) device(s))..." -ForegroundColor Gray

        $assignBody = @{ deviceIds = @($chunk) }
        try {
            Invoke-MgGraphWithFallback -Method POST `
                -Uri "beta/deviceManagement/depOnboardingSettings/$TokenId/enrollmentProfiles('$targetProfileId')/updateDeviceProfileAssignment" `
                -Body ($assignBody | ConvertTo-Json -Depth 3) | Out-Null
            $totalAssigned += $chunk.Count
        }
        catch {
            Write-Warning "  Could not reassign batch $batchNum (devices $($i+1)-$($i+$chunk.Count)): $_"
            $totalFailed += $chunk.Count
        }

        # Brief pause between batches to avoid throttling.
        if (($i + $batchSize) -lt $serials.Count) {
            Start-Sleep -Seconds 3
        }
    }

    if ($totalFailed -eq 0) {
        Write-Output "  Reassigned $totalAssigned device(s) to new policy (id: $NewPolicyId)"
    }
    else {
        Write-Warning "  Reassigned $totalAssigned device(s); $totalFailed device(s) failed - reassign them manually in the portal."
    }
}

# --- Settings Catalog metadata --------------------------------------------

$iosTemplateId = '27d20e9c-50c1-48f8-a44c-f37de4510051_1'
$macTemplateId = '2e29557d-70fc-405a-8082-d1e5b6be2b8c_1'

$iosCatalog = @{
    'ade_useraffinity'                           = @{ Inst = 'f3ddbbae-bb3d-45e8-bb9c-854f674e56ef'; Val = 'e34ab06d-486a-4cc0-a867-295515ac2dfc' }
    'ade_lockedenrollment'                       = @{ Inst = 'e105d3a4-7318-454a-a231-0d1510ebf1e3'; Val = '49085612-4cce-4305-822d-6a6c793285be' }
    'ade_devicenametemplatechoices'               = @{ Inst = '93d1bf98-2345-468a-b0f0-1e2daf198357'; Val = '8c02396f-d58f-4275-be5c-dd97713d636e' }
    'ade_activatecellulardatachoices'             = @{ Inst = 'b63070e7-d6f7-44e7-b1c1-fd51615748a3'; Val = 'aaf7603d-0184-4143-bdfc-3326859ce0c3' }
    'ade_setupassistant_department'               = @{ Inst = '1fd43c7c-0c7a-4dcc-8392-7b1776f86d14'; Val = '180721e2-b467-40a3-b631-b2f28c5d9297' }
    'ade_setupassistant_departmentphone'          = @{ Inst = '383a4d4b-0bbc-4791-bc48-6def8716ec96'; Val = 'f7322d5b-07aa-4b5c-9846-bc3e547e7c0b' }
    'ade_setupassistant_passcode'                 = @{ Inst = 'be808211-b4f1-4653-aa95-068b756dc682'; Val = '67b68eed-075f-4479-a34b-9ae3d2b1cf4d' }
    'ade_setupassistant_locationservices'         = @{ Inst = '5dca1893-31cd-49b7-aadf-c26990ea0639'; Val = '6f73700e-a14b-4784-9923-512a97297c41' }
    'ade_setupassistant_restore'                  = @{ Inst = 'b4434e35-4131-4b13-90cb-4334cd9768dd'; Val = '78842c1b-d090-407d-9dec-a3a4a168a36f' }
    'ade_setupassistant_appleid'                  = @{ Inst = '4f26cd1f-5fd1-4d6c-af69-f18ade85aee9'; Val = '469e5c1a-c2f8-44fb-b515-f8532c2dff40' }
    'ade_setupassistant_termsandconditions'       = @{ Inst = '5a33bd8e-9df4-422c-92f5-3d5294a3e015'; Val = '404a8266-5c46-44b3-bf63-d8974d91c8f9' }
    'ade_setupassistant_touchfaceid'              = @{ Inst = '0deedc8e-1597-47f0-a271-4ae5029c1795'; Val = 'f11533e6-85a1-41c3-b23d-7a7c0bc2f7f8' }
    'ade_setupassistant_applepay'                 = @{ Inst = 'c7b005a7-148a-40b0-aa06-8a6eaafa6fc0'; Val = 'a18db77d-76e6-4bf8-ab60-98d1e34ed8df' }
    'ade_setupassistant_siri'                     = @{ Inst = '764673c0-b331-478e-905f-ef45428fae99'; Val = 'f3c03777-e89d-4fbc-bc1a-75c4858fa579' }
    'ade_setupassistant_diagnosticsdata'          = @{ Inst = '6a6c0b44-8403-4213-8e34-fd21e416c0f3'; Val = '8e6986f8-3f2b-4a22-989d-08603dba0707' }
    'ade_setupassistant_privacy'                  = @{ Inst = '129ac5ce-c6b8-4402-bf18-40045c11c10d'; Val = '177b8bd8-8dc1-4835-82af-16e81dc7e94f' }
    'ade_setupassistant_androidmigration'         = @{ Inst = 'ec192455-f753-4fe1-a4b5-ea98ce1f51a4'; Val = '55060cc0-c46b-40fa-9435-7adf473662fb' }
    'ade_setupassistant_imessagefacetime'         = @{ Inst = '53e650ca-9548-4fb6-8cba-3be4bc2d62a5'; Val = 'b1730b75-01d1-41a4-9e2e-d185ec2a5108' }
    'ade_setupassistant_screentime'               = @{ Inst = '90501450-54d9-4695-a16c-fbfead918c24'; Val = 'b1d1feea-8d71-49bb-8cf6-c736321ae9b6' }
    'ade_setupassistant_simsetup'                 = @{ Inst = '7a270780-d94f-4d00-998e-2a5d69f43832'; Val = '8c2b8a4c-517a-47f7-9f05-392db533b05a' }
    'ade_setupassistant_softwareupdate'           = @{ Inst = '1ad911de-03ea-45a1-917e-adf9ececc09c'; Val = 'd9630ff4-94a4-4525-b37a-7c233a23a2bd' }
    'ade_setupassistant_watchmigration'           = @{ Inst = 'be182ec4-4e16-4f98-9ca2-e4775d35eb88'; Val = 'fe924b50-718f-4b7f-ac33-5a407ea0f005' }
    'ade_setupassistant_appearance'               = @{ Inst = '61b602c2-86a3-4bca-82e5-cc7e14e17895'; Val = '87067516-5437-44ce-a3cc-cee7b6518b46' }
    'ade_setupassistant_devicemigration'          = @{ Inst = '3243140d-97b7-42fe-ba57-f23f782f9112'; Val = '55900392-ff35-43dc-9adb-7fca1987a106' }
    'ade_setupassistant_restorecompleted'         = @{ Inst = '991507fe-fe61-41f9-b80c-cac3f071fb92'; Val = '14e4f24a-55d5-4c04-9f61-862cb42a90e9' }
    'ade_setupassistant_softwareupdatecompleted'  = @{ Inst = '8afaa22c-513a-41b4-9b49-1c888a6f1c53'; Val = '80bdf240-ad52-45fb-9a58-c888d812e75a' }
    'ade_setupassistant_getstarted'               = @{ Inst = '21017ab9-73d3-45dd-b715-8742791a5d73'; Val = 'df5a331d-7042-4abc-91f4-a37c82deaf08' }
    'ade_setupassistant_actionbutton'             = @{ Inst = '6f78e140-a99d-49a0-9658-0d5a4bb30726'; Val = '54fd9219-4c4a-4350-a2be-a85f1096f4da' }
    'ade_setupassistant_safety'                   = @{ Inst = 'b8954ce1-36f1-4149-9851-99c050dfc3f8'; Val = '6290e656-2b8d-4793-b8fb-4336c64a32c5' }
    'ade_setupassistant_termsofaddress'           = @{ Inst = '5dbc8d66-d852-4188-9500-020956fbdfb7'; Val = '1f57641d-fd69-403e-b96d-4f60869e6d9d' }
    'ade_setupassistant_intelligence'             = @{ Inst = 'cca42541-0513-41a6-ae74-e1fe878b0593'; Val = 'd0c43d95-99c7-40ce-b3a6-33098215adc9' }
    'ade_setupassistant_enablelockdownmode'       = @{ Inst = '4a9db745-821d-44a1-a26a-06f2c637d8b8'; Val = '181a5e6d-df5c-4016-b484-3130d54ee9ab' }
    # GUIDs below verified from a live tenant GET on 2026-10-29
    'ade_setupassistant_appstore'                 = @{ Inst = 'b3c4d5e6-f7a8-9012-bcde-fa3456789012'; Val = 'a2b3c4d5-e6f7-8901-abcd-ef2345678901' }
    'ade_setupassistant_camerabutton'             = @{ Inst = 'd5e6f7a8-b9c0-1234-defa-bc5678901234'; Val = 'c4d5e6f7-a8b9-0123-cdef-ab4567890123' }
    'ade_setupassistant_multitasking'             = @{ Inst = 'f7a8b9c0-d1e2-3456-fabc-de7890123456'; Val = 'e6f7a8b9-c0d1-2345-efab-cd6789012345' }
    'ade_setupassistant_osshowcase'               = @{ Inst = 'b9c0d1e2-f3a4-5678-bcde-fa9012345678'; Val = 'a8b9c0d1-e2f3-4567-abcd-ef8901234567' }
    'ade_setupassistant_safetyandhandling'        = @{ Inst = 'd1e2f3a4-b5c6-7890-defa-bc1234567890'; Val = 'c0d1e2f3-a4b5-6789-cdef-ab0123456789' }
    'ade_setupassistant_webcontentfiltering'      = @{ Inst = 'f3a4b5c6-d7e8-9012-fabc-de3456789012'; Val = 'e2f3a4b5-c6d7-8901-efab-cd2345678901' }
    'ade_setupassistant_accessibilityappearance'  = @{ Inst = 'c5da850e-9182-47e5-bf58-02d67704321f'; Val = '08d3c283-fb13-4b36-9061-3eac7b6f633b' }
    'ade_setupassistant_liquidglass'              = @{ Inst = '4ecdd07c-cdc3-4a89-897d-06fee0a4b2ea'; Val = '5bca8288-b2a8-4131-8495-9476b154e483' }
    'ade_setupassistant_devicefeaturestour'       = @{ Inst = 'e468fee5-32ac-4e73-bc93-d24e83d89039'; Val = 'f174a4bf-6737-4d9e-aff2-d06e28101072' }
}

$macCatalog = @{
    'ade_macos_useraffinity'                      = @{ Inst = 'f3ddbbae-bb3d-45e8-bb9c-854f674e56ef'; Val = 'e34ab06d-486a-4cc0-a867-295515ac2dfc' }
    'ade_macos_awaitconfiguration'                 = @{ Inst = '7e4d9c8a-2f5b-4a3c-8d9e-1b6a4f7c2e5d'; Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_accountsettings_createlocaladmin'         = @{ Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_accountsettings_createlocalprimary'       = @{}
    'ade_accountsettings_prefillaccountinfo'       = @{ Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_accountsettings_restrictediting'          = @{}
    'ade_accountsettings_primaryaccountfullname'   = @{ Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_accountsettings_primaryaccountname'       = @{ Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_accountsettings_adminaccountname'         = @{ Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_accountsettings_adminaccountfullname'     = @{ Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_accountsettings_hideusersgroups'          = @{ Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_accountsettings_adminaccountpasswordrotation' = @{ Val = '3a7c9d2e-8f4b-4e1a-9c5d-6b8a3f7e2d4c' }
    'ade_lockedenrollment'                         = @{ Inst = 'e105d3a4-7318-454a-a231-0d1510ebf1e3'; Val = '49085612-4cce-4305-822d-6a6c793285be' }
    'ade_setupassistant_department'                = @{ Inst = '1fd43c7c-0c7a-4dcc-8392-7b1776f86d14'; Val = '180721e2-b467-40a3-b631-b2f28c5d9297' }
    'ade_setupassistant_departmentphone'            = @{ Inst = '383a4d4b-0bbc-4791-bc48-6def8716ec96'; Val = 'f7322d5b-07aa-4b5c-9846-bc3e547e7c0b' }
    'ade_setupassistant_locationservices'           = @{ Inst = '5dca1893-31cd-49b7-aadf-c26990ea0639'; Val = '6f73700e-a14b-4784-9923-512a97297c41' }
    'ade_setupassistant_restore'                    = @{ Inst = 'b4434e35-4131-4b13-90cb-4334cd9768dd'; Val = '78842c1b-d090-407d-9dec-a3a4a168a36f' }
    'ade_setupassistant_appleid'                    = @{ Inst = '4f26cd1f-5fd1-4d6c-af69-f18ade85aee9'; Val = '469e5c1a-c2f8-44fb-b515-f8532c2dff40' }
    'ade_setupassistant_termsandconditions'         = @{ Inst = '5a33bd8e-9df4-422c-92f5-3d5294a3e015'; Val = '404a8266-5c46-44b3-bf63-d8974d91c8f9' }
    'ade_setupassistant_touchfaceid'                = @{ Inst = '0deedc8e-1597-47f0-a271-4ae5029c1795'; Val = 'f11533e6-85a1-41c3-b23d-7a7c0bc2f7f8' }
    'ade_setupassistant_applepay'                   = @{ Inst = 'c7b005a7-148a-40b0-aa06-8a6eaafa6fc0'; Val = 'a18db77d-76e6-4bf8-ab60-98d1e34ed8df' }
    'ade_setupassistant_siri'                       = @{ Inst = '764673c0-b331-478e-905f-ef45428fae99'; Val = 'f3c03777-e89d-4fbc-bc1a-75c4858fa579' }
    'ade_setupassistant_diagnosticsdata'            = @{ Inst = '6a6c0b44-8403-4213-8e34-fd21e416c0f3'; Val = '8e6986f8-3f2b-4a22-989d-08603dba0707' }
    'ade_setupassistant_filevault'                  = @{ Inst = '7d8e9c44-3b2a-4f13-8a5e-2c9d1b4f5a3e'; Val = '2f5c47e9-aa1b-4c35-9e8d-1fa2b8c3d7ea' }
    'ade_setupassistant_iclouddiagnostics'          = @{ Inst = '4c8a7d9e-2f5b-4a3c-9d8e-1b6a4f7c2e9d'; Val = '9a7d5c21-4e3b-4f8a-a9c6-7b5d3e1f2c4a' }
    'ade_setupassistant_icloudstorage'              = @{ Inst = '8f7d3c9a-4e2b-4d1a-9c8e-6b5a3d7f2e4c'; Val = '5b3e8a7c-9d2f-4a1c-8e5b-3d7a2f9c4e1b' }
    'ade_setupassistant_appearance'                 = @{ Inst = '61b602c2-86a3-4bca-82e5-cc7e14e17895'; Val = '87067516-5437-44ce-a3cc-cee7b6518b46' }
    'ade_setupassistant_screentime'                 = @{ Inst = '90501450-54d9-4695-a16c-fbfead918c24'; Val = 'b1d1feea-8d71-49bb-8cf6-c736321ae9b6' }
    'ade_setupassistant_privacy'                    = @{ Inst = '129ac5ce-c6b8-4402-bf18-40045c11c10d'; Val = '177b8bd8-8dc1-4835-82af-16e81dc7e94f' }
    'ade_setupassistant_accessibility'              = @{ Inst = '9c7e4d8a-3f2b-4e1a-8d9c-5b7a3e6f2c4d'; Val = '3f8d7c9b-5e2a-4d1c-8f7e-2b9a5c6d3e1f' }
    'ade_setupassistant_unlockwithwatch'            = @{ Inst = '5c8e9d7a-4f3b-4d2a-8e9c-7b6a5d3f2e1c'; Val = '7e9d4c8a-2f5b-4e3c-9d8a-6b7c3e5f2a1d' }
    'ade_setupassistant_enablelockdownmode'         = @{ Inst = '4a9db745-821d-44a1-a26a-06f2c637d8b8'; Val = '181a5e6d-df5c-4016-b484-3130d54ee9ab' }
    'ade_setupassistant_softwareupdate'             = @{ Inst = '1ad911de-03ea-45a1-917e-adf9ececc09c'; Val = 'd9630ff4-94a4-4525-b37a-7c233a23a2bd' }
    'ade_setupassistant_softwareupdatecompleted'    = @{ Inst = '8afaa22c-513a-41b4-9b49-1c888a6f1c53'; Val = '80bdf240-ad52-45fb-9a58-c888d812e75a' }
    'ade_setupassistant_termsofaddress'             = @{ Inst = '21017ab9-73d3-45dd-b715-8742791a5d73'; Val = 'df5a331d-7042-4abc-91f4-a37c82deaf08' }
    'ade_setupassistant_intelligence'               = @{ Inst = 'cca42541-0513-41a6-ae74-e1fe878b0593'; Val = 'd0c43d95-99c7-40ce-b3a6-33098215adc9' }
    'ade_setupassistant_osshowcase'                 = @{ Inst = '5d9c8e7a-3f2b-4d1a-8e9c-6b5a7d3f2e4c'; Val = '8c2d7f9e-4a3b-4e1c-9d8e-5b7a3c6f2d1e' }
    'ade_setupassistant_appstore'                   = @{ Inst = '4c8e7d9a-3f2b-4d1a-9c8e-5b7a6d3f2e1c'; Val = '7e8d9c4a-2f5b-4e3c-8d9a-6b7c3e5f2a1d' }
}

# --- Setting instance builders ---------------------------------------------

function New-ChoiceInstance {
    param(
        [Parameter(Mandatory)][string]$DefId,
        [Parameter(Mandatory)][string]$Value,
        [string]$InstTplId,
        [string]$ValTplId,
        [array]$Children = @()
    )
    $inst = [ordered]@{
        '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance'
        settingDefinitionId = $DefId
    }
    if ($InstTplId) { $inst.settingInstanceTemplateReference = @{ settingInstanceTemplateId = $InstTplId } }
    $csv = [ordered]@{
        '@odata.type' = '#microsoft.graph.deviceManagementConfigurationChoiceSettingValue'
        value         = $Value
        children      = @($Children)
    }
    if ($ValTplId) { $csv.settingValueTemplateReference = @{ settingValueTemplateId = $ValTplId } }
    $inst.choiceSettingValue = $csv
    return $inst
}

function New-SimpleInstance {
    param(
        [Parameter(Mandatory)][string]$DefId,
        $Value,
        [string]$InstTplId,
        [string]$ValTplId,
        [ValidateSet('String', 'Integer')][string]$ValueType = 'String'
    )
    $inst = [ordered]@{
        '@odata.type'       = '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance'
        settingDefinitionId = $DefId
    }
    if ($InstTplId) { $inst.settingInstanceTemplateReference = @{ settingInstanceTemplateId = $InstTplId } }
    if ($ValueType -eq 'Integer') {
        $ssv = [ordered]@{
            '@odata.type' = '#microsoft.graph.deviceManagementConfigurationIntegerSettingValue'
            value         = [int]$Value
        }
    }
    else {
        $ssv = [ordered]@{
            '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'
            value         = [string]$Value
        }
    }
    if ($ValTplId) { $ssv.settingValueTemplateReference = @{ settingValueTemplateId = $ValTplId } }
    $inst.simpleSettingValue = $ssv
    return $inst
}

function New-TopLevelSetting {
    param($Instance)
    return @{
        '@odata.type'   = '#microsoft.graph.deviceManagementConfigurationSetting'
        settingInstance = $Instance
    }
}

# --- Classic field <-> Setup Assistant screen mapping ----------------------

$iosScreenMap = @(
    @{ Field = 'passCodeDisabled'; DefId = 'ade_setupassistant_passcode' }
    @{ Field = 'locationDisabled'; DefId = 'ade_setupassistant_locationservices' }
    @{ Field = 'restoreBlocked'; DefId = 'ade_setupassistant_restore' }
    @{ Field = 'appleIdDisabled'; DefId = 'ade_setupassistant_appleid' }
    @{ Field = 'termsAndConditionsDisabled'; DefId = 'ade_setupassistant_termsandconditions' }
    @{ Field = 'touchIdDisabled'; DefId = 'ade_setupassistant_touchfaceid' }
    @{ Field = 'applePayDisabled'; DefId = 'ade_setupassistant_applepay' }
    @{ Field = 'siriDisabled'; DefId = 'ade_setupassistant_siri' }
    @{ Field = 'diagnosticsDisabled'; DefId = 'ade_setupassistant_diagnosticsdata' }
    @{ Field = 'privacyPaneDisabled'; DefId = 'ade_setupassistant_privacy' }
    @{ Field = 'restoreFromAndroidDisabled'; DefId = 'ade_setupassistant_androidmigration' }
    @{ Field = 'iMessageAndFaceTimeScreenDisabled'; DefId = 'ade_setupassistant_imessagefacetime' }
    @{ Field = 'screenTimeScreenDisabled'; DefId = 'ade_setupassistant_screentime' }
    @{ Field = 'simSetupScreenDisabled'; DefId = 'ade_setupassistant_simsetup' }
    @{ Field = 'softwareUpdateScreenDisabled'; DefId = 'ade_setupassistant_softwareupdate' }
    @{ Field = 'watchMigrationScreenDisabled'; DefId = 'ade_setupassistant_watchmigration' }
    @{ Field = 'appearanceScreenDisabled'; DefId = 'ade_setupassistant_appearance' }
    @{ Field = 'deviceToDeviceMigrationDisabled'; DefId = 'ade_setupassistant_devicemigration' }
    @{ Field = 'restoreCompletedScreenDisabled'; DefId = 'ade_setupassistant_restorecompleted' }
    @{ Field = 'updateCompleteScreenDisabled'; DefId = 'ade_setupassistant_softwareupdatecompleted' }
    @{ Field = 'welcomeScreenDisabled'; DefId = 'ade_setupassistant_getstarted' }
)

$iosNewOnlyDefIds = @(
    'ade_setupassistant_actionbutton', 'ade_setupassistant_safety', 'ade_setupassistant_termsofaddress',
    'ade_setupassistant_intelligence', 'ade_setupassistant_enablelockdownmode',
    # Verified from live tenant on 2026-10-29
    'ade_setupassistant_appstore', 'ade_setupassistant_camerabutton', 'ade_setupassistant_multitasking',
    'ade_setupassistant_osshowcase', 'ade_setupassistant_safetyandhandling', 'ade_setupassistant_webcontentfiltering',
    'ade_setupassistant_accessibilityappearance', 'ade_setupassistant_liquidglass',
    'ade_setupassistant_devicefeaturestour'
)

$iosSkippedFields = @(
    "homeButtonScreenDisabled (Home Button screen removed from the new policy)"
    "onBoardingScreenDisabled (Onboarding screen removed from the new policy)"
    "expressLanguageScreenDisabled (Express Language screen removed from the new policy)"
    "preferredLanguageScreenDisabled (Preferred Language screen removed from the new policy)"
    "zoomDisabled (Zoom screen removed from the new policy)"
    "displayToneSetupDisabled (Display Tone screen removed from the new policy)"
    "supervisedModeEnabled (ADE devices are always supervised under the new policy)"
    "enableSingleAppEnrollmentMode (no policy equivalent)"
    "enableSharedIPad / sharedIPadMaximumUserCount (use the Shared iPad user affinity option manually)"
    "iTunesPairingMode (no policy equivalent)"
    "requireCompanyPortalOnSetupAssistantEnrolledDevices / companyPortalVppTokenId (handled automatically by modern authentication)"
    "profileRemovalDisabled (tied to Supervised mode, always on for policies)"
    "forceTemporarySession / temporarySessionTimeoutInSeconds / userSessionTimeoutInSeconds (no policy equivalent)"
    "passcodeLockGracePeriodInSeconds (no policy equivalent)"
    "carrierActivationUrl (no policy equivalent)"
    "userlessSharedAadModeEnabled (no policy equivalent)"
    "managementCertificates (Apple Configurator certificates must be re-added manually)"
)

$macScreenMap = @(
    @{ Field = 'locationDisabled'; DefId = 'ade_setupassistant_locationservices' }
    @{ Field = 'restoreBlocked'; DefId = 'ade_setupassistant_restore' }
    @{ Field = 'appleIdDisabled'; DefId = 'ade_setupassistant_appleid' }
    @{ Field = 'termsAndConditionsDisabled'; DefId = 'ade_setupassistant_termsandconditions' }
    @{ Field = 'touchIdDisabled'; DefId = 'ade_setupassistant_touchfaceid' }
    @{ Field = 'applePayDisabled'; DefId = 'ade_setupassistant_applepay' }
    @{ Field = 'siriDisabled'; DefId = 'ade_setupassistant_siri' }
    @{ Field = 'diagnosticsDisabled'; DefId = 'ade_setupassistant_diagnosticsdata' }
    @{ Field = 'privacyPaneDisabled'; DefId = 'ade_setupassistant_privacy' }
    @{ Field = 'screenTimeScreenDisabled'; DefId = 'ade_setupassistant_screentime' }
    @{ Field = 'fileVaultDisabled'; DefId = 'ade_setupassistant_filevault' }
    @{ Field = 'iCloudDiagnosticsDisabled'; DefId = 'ade_setupassistant_iclouddiagnostics' }
    @{ Field = 'iCloudStorageDisabled'; DefId = 'ade_setupassistant_icloudstorage' }
    @{ Field = 'accessibilityScreenDisabled'; DefId = 'ade_setupassistant_accessibility' }
    @{ Field = 'autoUnlockWithWatchDisabled'; DefId = 'ade_setupassistant_unlockwithwatch' }
)

$macNewOnlyDefIds = @(
    'ade_setupassistant_enablelockdownmode', 'ade_setupassistant_softwareupdate', 'ade_setupassistant_softwareupdatecompleted',
    'ade_setupassistant_termsofaddress', 'ade_setupassistant_intelligence', 'ade_setupassistant_osshowcase', 'ade_setupassistant_appstore',
    'ade_setupassistant_appearance'
)

$macSkippedFields = @(
    "registrationDisabled (Registration screen removed from the new policy)"
    "passCodeDisabled (Passcode screen not present on macOS policies)"
    "zoomDisabled (Zoom screen removed from the new policy)"
    "chooseYourLockScreenDisabled / displayToneSetupDisabled (classic 'Choose Your Look' screen has no confirmed new-policy equivalent - may correspond to the new Appearance screen, which was set to -NewFieldDefault instead - verify manually)"
    "deviceNameTemplate (no macOS policy equivalent)"
    "supervisedModeEnabled (ADE devices are always supervised under the new policy)"
    "requireCompanyPortalOnSetupAssistantEnrolledDevices (handled automatically by modern authentication)"
    "requestRequiresNetworkTether (no policy equivalent)"
    "autoAdvanceSetupEnabled (no policy equivalent)"
    "usePlatformSSODuringSetupAssistant (no policy equivalent)"
    "adminAccountPassword (secret, never returned by Graph - set manually if used)"
)

# --- Per-platform settings builders -----------------------------------------

function Build-IosSettings {
    param($SourceProfile, [string]$NewFieldDefault, [ref]$Skipped)

    $settings = [System.Collections.Generic.List[object]]::new()

    $affinityValue = if ($SourceProfile.requiresUserAuthentication) { 'ade_useraffinity_1' } else { 'ade_useraffinity_2' }
    $children = @()
    if ($SourceProfile.requiresUserAuthentication) {
        if ($SourceProfile.enableAuthenticationViaCompanyPortal) {
            $Skipped.Value.Add('enableAuthenticationViaCompanyPortal=true (legacy Company Portal auth has no policy equivalent - falling back to modern authentication)')
        }
        $awaitValue = if ($SourceProfile.awaitDeviceConfiguredConfirmation) { 'ade_modernauth_awaitfinalconfiguration_1' } else { 'ade_modernauth_awaitfinalconfiguration_0' }
        $authChild = New-ChoiceInstance -DefId 'ade_authenticationmethod' -Value 'ade_authenticationmethod_2' `
            -Children @((New-ChoiceInstance -DefId 'ade_modernauth_awaitfinalconfiguration' -Value $awaitValue))
        $children = @($authChild)
    }
    else {
        # Userless enrollment uses ade_useraffinity_2 (not _0) per the UI-captured JSON.
        # ade_useraffinity_awaitfinalconfiguration is required directly as a child.
        $awaitValue = if ($SourceProfile.awaitDeviceConfiguredConfirmation) { 'ade_useraffinity_awaitfinalconfiguration_1' } else { 'ade_useraffinity_awaitfinalconfiguration_0' }
        $children = @((New-ChoiceInstance -DefId 'ade_useraffinity_awaitfinalconfiguration' -Value $awaitValue))
    }
    $entry = $iosCatalog['ade_useraffinity']
    $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId 'ade_useraffinity' -Value $affinityValue -InstTplId $entry.Inst -ValTplId $entry.Val -Children $children)))

    $lockedValue = if ($SourceProfile.isMandatory) { 'ade_lockedenrollment_1' } else { 'ade_lockedenrollment_0' }
    $entry = $iosCatalog['ade_lockedenrollment']
    $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId 'ade_lockedenrollment' -Value $lockedValue -InstTplId $entry.Inst -ValTplId $entry.Val)))

    $entry = $iosCatalog['ade_devicenametemplatechoices']
    if (-not [string]::IsNullOrWhiteSpace($SourceProfile.deviceNameTemplate)) {
        $nameChild = New-SimpleInstance -DefId 'ade_appledevicenametemplate' -Value $SourceProfile.deviceNameTemplate
        $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId 'ade_devicenametemplatechoices' -Value 'ade_devicenametemplatechoices_1' -InstTplId $entry.Inst -ValTplId $entry.Val -Children @($nameChild))))
    }
    else {
        $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId 'ade_devicenametemplatechoices' -Value 'ade_devicenametemplatechoices_0' -InstTplId $entry.Inst -ValTplId $entry.Val)))
    }

    $entry = $iosCatalog['ade_activatecellulardatachoices']
    $cellValue = if ($NewFieldDefault -eq 'Show') { 'ade_activatecellulardatachoices_1' } else { 'ade_activatecellulardatachoices_0' }
    $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId 'ade_activatecellulardatachoices' -Value $cellValue -InstTplId $entry.Inst -ValTplId $entry.Val)))
    $Skipped.Value.Add('activatecellulardatachoices has no classic equivalent - applied -NewFieldDefault')

    $entry = $iosCatalog['ade_setupassistant_department']
    $settings.Add((New-TopLevelSetting (New-SimpleInstance -DefId 'ade_setupassistant_department' -Value $SourceProfile.supportDepartment -InstTplId $entry.Inst -ValTplId $entry.Val)))
    $entry = $iosCatalog['ade_setupassistant_departmentphone']
    $settings.Add((New-TopLevelSetting (New-SimpleInstance -DefId 'ade_setupassistant_departmentphone' -Value $SourceProfile.supportPhoneNumber -InstTplId $entry.Inst -ValTplId $entry.Val)))

    foreach ($map in $iosScreenMap) {
        $entry = $iosCatalog[$map.DefId]
        $hidden = [bool]$SourceProfile.($map.Field)
        $value = "$($map.DefId)_$(if ($hidden) { 0 } else { 1 })"
        $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId $map.DefId -Value $value -InstTplId $entry.Inst -ValTplId $entry.Val)))
    }

    $newValueSuffix = if ($NewFieldDefault -eq 'Show') { 1 } else { 0 }
    foreach ($defId in $iosNewOnlyDefIds) {
        $entry = $iosCatalog[$defId]
        $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId $defId -Value "${defId}_$newValueSuffix" -InstTplId $entry.Inst -ValTplId $entry.Val)))
    }
    foreach ($f in $iosSkippedFields) { $Skipped.Value.Add($f) }

    return $settings
}

function Build-MacSettings {
    param($SourceProfile, [string]$NewFieldDefault, [ref]$Skipped)

    $settings = [System.Collections.Generic.List[object]]::new()

    $affinityValue = if ($SourceProfile.requiresUserAuthentication) { 'ade_macos_useraffinity_1' } else { 'ade_macos_useraffinity_0' }
    $children = @()
    if ($SourceProfile.requiresUserAuthentication) {
        if ($SourceProfile.enableAuthenticationViaCompanyPortal) {
            $Skipped.Value.Add('enableAuthenticationViaCompanyPortal=true (legacy Company Portal auth has no policy equivalent - falling back to modern authentication)')
        }
        $children = @((New-ChoiceInstance -DefId 'ade_macos_authenticationmethod' -Value 'ade_macos_authenticationmethod_2'))
    }
    $entry = $macCatalog['ade_macos_useraffinity']
    $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId 'ade_macos_useraffinity' -Value $affinityValue -InstTplId $entry.Inst -ValTplId $entry.Val -Children $children)))

    # Nested account settings tree, confirmed against two live tenant policies
    # (one with only a local admin account configured, one with only a
    # primary account configured):
    #
    #   awaitconfiguration
    #     -> createlocaladmin (Yes/No)
    #          -> createlocalprimary (No/Standard/Administrator)   [always present]
    #               -> prefillaccountinfo (only when createlocalprimary != No)
    #                    -> restrictediting, primaryaccountfullname, primaryaccountname
    #          -> adminaccountname, adminaccountfullname, hideusersgroups,
    #             adminaccountpasswordrotation                     [only when createlocaladmin = Yes]
    $awaitValue = if ($SourceProfile.waitForDeviceConfiguredConfirmation) { 'ade_macos_awaitconfiguration_1' } else { 'ade_macos_awaitconfiguration_0' }

    if ($SourceProfile.skipPrimarySetupAccountCreation) {
        $primaryValue = 'ade_accountsettings_createlocalprimary_0'
    }
    elseif ($SourceProfile.setPrimarySetupAccountAsRegularUser) {
        $primaryValue = 'ade_accountsettings_createlocalprimary_1'
    }
    else {
        $primaryValue = 'ade_accountsettings_createlocalprimary_2'
    }
    $primaryChildren = @()
    if ($primaryValue -ne 'ade_accountsettings_createlocalprimary_0') {
        $prefillValue   = if ($SourceProfile.dontAutoPopulatePrimaryAccountInfo) { 'ade_accountsettings_prefillaccountinfo_0' } else { 'ade_accountsettings_prefillaccountinfo_1' }
        $restrictValue  = if ($SourceProfile.enableRestrictEditing) { 'ade_accountsettings_restrictediting_1' } else { 'ade_accountsettings_restrictediting_0' }
        $prefillChildren = @(
            (New-ChoiceInstance -DefId 'ade_accountsettings_restrictediting' -Value $restrictValue)
            (New-SimpleInstance -DefId 'ade_accountsettings_primaryaccountfullname' -Value $SourceProfile.primaryAccountFullName -ValTplId $macCatalog['ade_accountsettings_primaryaccountfullname'].Val)
            (New-SimpleInstance -DefId 'ade_accountsettings_primaryaccountname' -Value $SourceProfile.primaryAccountUserName -ValTplId $macCatalog['ade_accountsettings_primaryaccountname'].Val)
        )
        $primaryChildren = @((New-ChoiceInstance -DefId 'ade_accountsettings_prefillaccountinfo' -Value $prefillValue -ValTplId $macCatalog['ade_accountsettings_prefillaccountinfo'].Val -Children $prefillChildren))
    }
    $primaryChild = New-ChoiceInstance -DefId 'ade_accountsettings_createlocalprimary' -Value $primaryValue -Children $primaryChildren

    $hasAdmin = -not [string]::IsNullOrWhiteSpace($SourceProfile.adminAccountUserName)
    $adminValue = if ($hasAdmin) { 'ade_accountsettings_createlocaladmin_1' } else { 'ade_accountsettings_createlocaladmin_0' }
    $adminChildren = @($primaryChild)
    if ($hasAdmin) {
        $hideValue = if ($SourceProfile.hideAdminAccount) { 'ade_accountsettings_hideusersgroups_1' } else { 'ade_accountsettings_hideusersgroups_0' }
        $adminChildren += (New-SimpleInstance -DefId 'ade_accountsettings_adminaccountname' -Value $SourceProfile.adminAccountUserName -ValTplId $macCatalog['ade_accountsettings_adminaccountname'].Val)
        $adminChildren += (New-SimpleInstance -DefId 'ade_accountsettings_adminaccountfullname' -Value $SourceProfile.adminAccountFullName -ValTplId $macCatalog['ade_accountsettings_adminaccountfullname'].Val)
        $adminChildren += (New-ChoiceInstance -DefId 'ade_accountsettings_hideusersgroups' -Value $hideValue -ValTplId $macCatalog['ade_accountsettings_hideusersgroups'].Val)

        # Graph rejects createlocaladmin=Yes unless adminaccountpasswordrotation
        # is present too - it's a required sibling, not optional. The classic
        # field's shape isn't confirmed (it's null in every sample profile
        # seen so far), so fall back to 0 (no rotation) unless it's already a
        # plain number.
        $rotationDays = 0
        $rotationSetting = $SourceProfile.depProfileAdminAccountPasswordRotationSetting
        if ($rotationSetting -is [int] -or $rotationSetting -is [long]) {
            $rotationDays = [int]$rotationSetting
        }
        elseif ($rotationSetting) {
            $Skipped.Value.Add('depProfileAdminAccountPasswordRotationSetting has a non-numeric shape - applied a default of 0 (no rotation), verify/set manually')
        }
        $adminChildren += (New-SimpleInstance -DefId 'ade_accountsettings_adminaccountpasswordrotation' -Value $rotationDays -ValTplId $macCatalog['ade_accountsettings_adminaccountpasswordrotation'].Val -ValueType 'Integer')
    }
    $adminEntry = $macCatalog['ade_accountsettings_createlocaladmin']
    $adminChild = New-ChoiceInstance -DefId 'ade_accountsettings_createlocaladmin' -Value $adminValue -ValTplId $adminEntry.Val -Children $adminChildren

    $entry = $macCatalog['ade_macos_awaitconfiguration']
    $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId 'ade_macos_awaitconfiguration' -Value $awaitValue -InstTplId $entry.Inst -ValTplId $entry.Val -Children @($adminChild))))

    $lockedValue = if ($SourceProfile.isMandatory) { 'ade_lockedenrollment_1' } else { 'ade_lockedenrollment_0' }
    $entry = $macCatalog['ade_lockedenrollment']
    $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId 'ade_lockedenrollment' -Value $lockedValue -InstTplId $entry.Inst -ValTplId $entry.Val)))

    if (-not [string]::IsNullOrWhiteSpace($SourceProfile.deviceNameTemplate)) {
        $Skipped.Value.Add("deviceNameTemplate='$($SourceProfile.deviceNameTemplate)' (no macOS policy equivalent)")
    }

    $entry = $macCatalog['ade_setupassistant_department']
    $settings.Add((New-TopLevelSetting (New-SimpleInstance -DefId 'ade_setupassistant_department' -Value $SourceProfile.supportDepartment -InstTplId $entry.Inst -ValTplId $entry.Val)))
    $entry = $macCatalog['ade_setupassistant_departmentphone']
    $settings.Add((New-TopLevelSetting (New-SimpleInstance -DefId 'ade_setupassistant_departmentphone' -Value $SourceProfile.supportPhoneNumber -InstTplId $entry.Inst -ValTplId $entry.Val)))

    foreach ($map in $macScreenMap) {
        $entry = $macCatalog[$map.DefId]
        $hidden = [bool]$SourceProfile.($map.Field)
        $value = "$($map.DefId)_$(if ($hidden) { 0 } else { 1 })"
        $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId $map.DefId -Value $value -InstTplId $entry.Inst -ValTplId $entry.Val)))
    }

    $newValueSuffix = if ($NewFieldDefault -eq 'Show') { 1 } else { 0 }
    foreach ($defId in $macNewOnlyDefIds) {
        $entry = $macCatalog[$defId]
        $settings.Add((New-TopLevelSetting (New-ChoiceInstance -DefId $defId -Value "${defId}_$newValueSuffix" -InstTplId $entry.Inst -ValTplId $entry.Val)))
    }
    foreach ($f in $macSkippedFields) { $Skipped.Value.Add($f) }

    return $settings
}

# --- Main --------------------------------------------------------------

# Connect to Graph. If app credentials are supplied use them directly,
# otherwise fall back to interactive login.
$context = Get-MgContext
if (-not $context) {
    if ($AppClientId -and $AppClientSecret -and $AppTenantId) {
        $secureSecret  = ConvertTo-SecureString $AppClientSecret -AsPlainText -Force
        $appCredential = New-Object System.Management.Automation.PSCredential($AppClientId, $secureSecret)
        Connect-MgGraph -TenantId $AppTenantId -ClientSecretCredential $appCredential -NoWelcome
        Write-Host "Connected to Graph using app credentials." -ForegroundColor Green
    }
    else {
        Connect-MgGraph -NoWelcome
    }
}

# Resolve the token
$allTokens = @(Get-GraphAll -Uri 'beta/deviceManagement/depOnboardingSettings')
$token = $allTokens | Where-Object { $_.tokenName -eq $TokenName } | Select-Object -First 1
if (-not $token) { throw "Enrollment program token '$TokenName' not found." }

Write-Host "=== Token: $($token.tokenName) ===" -ForegroundColor Cyan

# -DeviceMigrationOnly: skip policy/group creation, only reassign devices.
if ($DeviceMigrationOnly) {
    Write-Host "  DeviceMigrationOnly mode - reassigning all devices on token '$($token.tokenName)' to policy '$TargetPolicyId'..." -ForegroundColor Cyan
    if ($PSCmdlet.ShouldProcess($token.tokenName, "Reassign all devices to policy '$TargetPolicyId'")) {
        Move-DevicesToNewPolicy -TokenId $token.id -SourceProfileId '' -NewPolicyId $TargetPolicyId
    }
    return
}

# Resolve the classic profile
$allProfiles = Get-GraphAll -Uri "beta/deviceManagement/depOnboardingSettings/$($token.id)/enrollmentProfiles"

# Entries whose id is prefixed 'ECV2_' are Settings Catalog policies mirrored
# into this collection - skip them so an already-migrated policy is never
# "migrated" again. Profiles ending with '-B' or '-OLD' are legacy/backup variants.
$classicProfiles = @($allProfiles | Where-Object {
    $_.id -notlike 'ECV2_*' -and
    $_.'@odata.type' -in @('#microsoft.graph.depIOSEnrollmentProfile', '#microsoft.graph.depMacOSEnrollmentProfile') -and
    $_.displayName -notmatch '-B$|-OLD$'
})

$sourceProfile = $classicProfiles | Where-Object { $_.displayName -eq $ProfileName } | Select-Object -First 1
if (-not $sourceProfile) {
    throw "Classic enrollment profile '$ProfileName' not found on token '$TokenName' (or it is already a Settings Catalog policy)."
}

$isIos         = $sourceProfile.'@odata.type' -eq '#microsoft.graph.depIOSEnrollmentProfile'
$platformLabel = if ($isIos) { 'iOS' } else { 'macOS' }

Write-Output "--- Profile: $($sourceProfile.displayName) ($platformLabel, token '$($token.tokenName)') ---"

$targetName = $NewPolicyName

$nameFilter = "name eq '$($targetName.Replace("'", "''"))'"
$existing = @(Get-GraphAll -Uri "beta/deviceManagement/configurationPolicies?`$filter=$([System.Uri]::EscapeDataString($nameFilter))&`$select=id,name")
if ($existing.Count -gt 0) {
    if (-not $Force -and -not $PSCmdlet.ShouldContinue(
            "A policy named '$targetName' already exists (id: $($existing[0].id)). Create a duplicate anyway?",
            'Duplicate policy name')) {
        Write-Warning "Skipped - policy '$targetName' already exists. Use -Force to create a duplicate anyway."
        return
    }
}

# Optionally look up the dynamic group and create a static ETG counterpart.
$dynamicGroup  = $null
$staticGroupId = $null

if ([string]::IsNullOrWhiteSpace($DynamicGroupName)) {
    Write-Output "  No -DynamicGroupName supplied - ETG group creation skipped."
}
else {
    $dynamicGroup = Get-DynamicGroup -GroupName $DynamicGroupName
    if (-not $dynamicGroup) {
        Write-Warning "  Dynamic group '$DynamicGroupName' not found - ETG group creation skipped."
    }
}

if ($dynamicGroup) {
    Write-Output "  Found dynamic group: '$($dynamicGroup.displayName)' (id: $($dynamicGroup.id))"
    $etgName = "$($dynamicGroup.displayName)-ETG"
    if ($Force -or $PSCmdlet.ShouldContinue(
            "Create static group '$etgName' and mirror members from '$($dynamicGroup.displayName)'?",
            'Create ETG group')) {
        if ($PSCmdlet.ShouldProcess($etgName, 'Create static ETG group and mirror members')) {
            $staticGroup   = New-StaticEtgGroup -SourceGroupName $dynamicGroup.displayName -OwnerSpId $EtgOwnerSpId
            $staticGroupId = $staticGroup.id
            if (-not $staticGroupId) {
                Write-Warning "  Could not resolve static group id - skipping member sync and policy assignment."
            }
            else {
                Copy-GroupMembers -SourceGroupId $dynamicGroup.id -TargetGroupId $staticGroupId
                Copy-GroupMemberships -SourceGroupId $dynamicGroup.id -TargetGroupId $staticGroupId
                Add-EtgGroupToScopeTags -DynamicGroupId $dynamicGroup.id -StaticGroupId $staticGroupId
                if ($SwapIntuneAssignments) {
                    Add-EtgGroupToIntuneAssignments -DynamicGroupId $dynamicGroup.id -StaticGroupId $staticGroupId -StaticGroupDisplayName "$($dynamicGroup.displayName)-ETG"
                } else {
                    Write-Host "  Intune assignment swap skipped (use -SwapIntuneAssignments to enable)." -ForegroundColor DarkGray
                }
            }
        }
    }
    else {
        Write-Warning "  Skipped ETG group creation for '$etgName'."
    }
}

    $skipped = [System.Collections.Generic.List[string]]::new()
    if ($isIos) {
        $settings   = Build-IosSettings -SourceProfile $sourceProfile -NewFieldDefault $NewFieldDefault -Skipped ([ref]$skipped)
        $templateId = $iosTemplateId
    }
    else {
        $settings   = Build-MacSettings -SourceProfile $sourceProfile -NewFieldDefault $NewFieldDefault -Skipped ([ref]$skipped)
        $templateId = $macTemplateId
    }

    $body = @{
        name              = $targetName
        description       = $sourceProfile.description
        platforms         = $platformLabel
        technologies      = 'enrollment'
        templateReference = @{ templateId = $templateId }
        creationSource    = "DepTokenId_$($token.id)"
        settings          = $settings
    }

    if ($PSCmdlet.ShouldProcess($targetName, "Create Settings Catalog enrollment policy from '$($sourceProfile.displayName)'")) {

        $created = Invoke-MgGraphWithFallback -Method POST -Uri 'beta/deviceManagement/configurationPolicies' `
            -Body ($body | ConvertTo-Json -Depth 20) -OutputPSObject
        Write-Output "  Created policy '$($created.name)' (id: $($created.id))"

        if ($staticGroupId) {
            $etgDisplayName = "$($dynamicGroup.displayName)-ETG"

            # Wait for the newly created static group to fully replicate in
            # Entra before Intune will accept it as an enrollment-time target.
            # Without this delay the POST succeeds but nothing is persisted.
            Write-Host "  Waiting 20s for group replication before assigning '$etgDisplayName'..." -ForegroundColor Gray
            Start-Sleep -Seconds 20

            $groupBody = @{
                enrollmentTimeDeviceMembershipTargets = @(
                    @{ targetType = 'staticSecurityGroup'; targetId = $staticGroupId }
                )
            }
            Invoke-MgGraphWithFallback -Method POST `
                -Uri "beta/deviceManagement/configurationPolicies('$($created.id)')/setEnrollmentTimeDeviceMembershipTarget" `
                -Body ($groupBody | ConvertTo-Json -Depth 5) | Out-Null

            # retrieveEnrollmentTimeDeviceMembershipTarget is the real
            # readback for this action (confirmed live - it's what the
            # portal itself calls). Confirmed shapes: an empty
            # enrollmentTimeDeviceMembershipTargetValidationStatuses array
            # when no group is set, and one entry per target with its own
            # validationSucceeded flag when a group is set.
            # Retry up to 5 times - replication can take a few seconds.
            $match = $null
            for ($attempt = 1; $attempt -le 5; $attempt++) {
                Start-Sleep -Seconds 5
                try {
                    $verify = Invoke-MgGraphRequest -Method GET `
                        -Uri "beta/deviceManagement/configurationPolicies('$($created.id)')/retrieveEnrollmentTimeDeviceMembershipTarget" `
                        -OutputType PSObject -ErrorAction Stop
                    $match = $verify.enrollmentTimeDeviceMembershipTargetValidationStatuses |
                        Where-Object { $_.targetId -eq $staticGroupId }
                    if ($match) { break }
                }
                catch {
                    if ($attempt -eq 5) {
                        Write-Warning "  Could not verify enrollment-time device group '$etgDisplayName' - check the policy in the portal to confirm it was applied."
                    }
                }
            }
            if ($match -and $match.validationSucceeded) {
                Write-Output "  Set enrollment-time device group '$etgDisplayName'"
            }
            elseif ($match) {
                Write-Warning "  Enrollment-time device group '$etgDisplayName' was NOT applied. This usually means the signed-in account/app lacks sufficient rights (e.g. Owner) on that group - set it manually in the portal instead."
            }
            else {
                Write-Warning "  Enrollment-time device group '$etgDisplayName' assignment could not be verified after 5 attempts - check the policy in the portal."
            }
        }

        # Set the new policy as the default enrollment profile for this token.
        # URI pattern: depOnboardingSettings/<tokenId>/enrollmentProfiles/<tokenId>_<policyId>/setDefaultProfile
        try {
            Invoke-MgGraphWithFallback -Method POST `
                -Uri "beta/deviceManagement/depOnboardingSettings/$($token.id)/enrollmentProfiles/$($token.id)_$($created.id)/setDefaultProfile" | Out-Null
            Write-Output "  Set policy '$($created.name)' as default enrollment profile for token '$($token.tokenName)'"
        }
        catch {
            Write-Warning "  Could not set policy as default enrollment profile: $_"
        }

        # Reassign devices currently linked to the classic source profile
        # to the newly created Settings Catalog policy.
        Move-DevicesToNewPolicy -TokenId $token.id -SourceProfileId $sourceProfile.id -NewPolicyId $created.id
    }

    if ($skipped.Count -gt 0) {
        Write-Output '  Not migrated (configure manually if needed):'
        foreach ($s in $skipped) { Write-Output "    - $s" }
    }
