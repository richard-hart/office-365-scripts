<#
    MIT License

    Copyright (c) Microsoft Corporation.

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE
#>

# Version 26.11.02.2244

<#
.SYNOPSIS
    Checks whether an Exchange Online tenant's sharing configuration can be migrated to Microsoft 365 Cross-Tenant Access Policy (XTAP), and generates the cmdlets to do it.
.DESCRIPTION
    Automates https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap

    By default the script is an assessment only. It collects Organization Relationships, Availability Address Spaces
    and Sharing Policies, and saves the collected data and analysis to a JSON bundle. It analyzes each item, shows whether it can be
    migrated to XTAP now (and if not, why), and writes:
      - A JSON bundle with collected configuration, analysis rows, and tenant resolution data.
      - CrossTenantAccessPolicyCalendarValidation_Summary.txt with the key results and warnings.

    Assessment includes additional Organization Relationship functionality that must be preserved, complete domain-to-tenant
    resolution, hybrid target indicators, ContactsSharing preservation, and potential capabilities of disabled configuration.
    Lookup failures include per-domain diagnostics, retained during offline replay.

    Optional switches add more:
      - -GenerateCommandScripts creates ready-to-review cmdlet scripts for creating the XTAP policies, disabling the old
        configuration for testing, rolling back, and cleaning up. Nothing is changed by this script itself.
      - -ProcessUsers counts the mailboxes assigned to each Sharing Policy. It queries every mailbox, so it is off by default.

    The script doesn't connect to Exchange Online. Connect with Connect-ExchangeOnline (Organization Management role)
    before running it. To analyze data collected earlier (for example by support), use -ImportData.
    Live runs check for script updates automatically; imported data is analyzed without an update check.
    Results are saved to files and displayed in the console, not returned as a PowerShell results object.
.PARAMETER OutputPath
    Folder where the results folder is created. Defaults to the folder containing this script.
.PARAMETER RunName
    Optional label for this run, used in results folder and file names, JSON metadata, and report headers.
    Each run also has an automatic timestamp. When importing, defaults to the saved run name.
.PARAMETER ImportData
    Reads a previously saved JSON bundle instead of collecting live data. No Exchange Online connection is required.
    Automatically skips the script update check so replay can run without network access.
.PARAMETER SkipTenantResolution
    By default the Microsoft Entra tenant ID of each external domain is looked up from the public
    login.microsoftonline.com OpenID Connect metadata endpoint. Only domain names are sent.
    Use this switch to skip the lookup. The generated scripts then need the tenant IDs filled in.
.PARAMETER EntraLoginHost
    Host used for the tenant ID lookup. Use it for sovereign clouds. Defaults to login.microsoftonline.com.
.PARAMETER GenerateCommandScripts
    Also creates the cmdlet scripts for the eligible items. Without it the script only does the assessment.
.PARAMETER ProcessUsers
    Counts the mailboxes assigned to each Sharing Policy with Get-EXOMailbox -ResultSize Unlimited (or Get-Mailbox if Get-EXOMailbox isn't available).
    This can take a long time in large organizations, so it only runs when requested. Counts identify unused policies.
    Generated sharing commands always require security groups matching each policy's mailbox assignments.
.PARAMETER Organization
    Collects from a specific tenant by passing -Organization to Get-OrganizationRelationship, Get-AvailabilityAddressSpace,
    Get-SharingPolicy and Get-EXOMailbox/Get-Mailbox, and adds it to the Exchange cmdlets (and Connect-MgGraph -TenantId) in the generated scripts.
    Use it when your session has access to other tenants. The script stops if a cmdlet in the session doesn't support the parameter.
.EXAMPLE
    Connect-ExchangeOnline
    .\CrossTenantAccessPolicyCalendarValidation.ps1
.EXAMPLE
    .\CrossTenantAccessPolicyCalendarValidation.ps1 -GenerateCommandScripts -ProcessUsers
.EXAMPLE
    .\CrossTenantAccessPolicyCalendarValidation.ps1 -RunName BeforeMigration -SkipTenantResolution
.EXAMPLE
    .\CrossTenantAccessPolicyCalendarValidation.ps1 -ImportData '.\BeforeMigration_CrossTenantAccessPolicyCalendarValidation_Data.json'
#>

[CmdletBinding(DefaultParameterSetName = "Live")]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = $PSScriptRoot,

    [Parameter(Mandatory = $false)]
    [string]$RunName,

    [Parameter(Mandatory = $true, ParameterSetName = "Offline")]
    [ValidateNotNullOrEmpty()]
    [string]$ImportData,

    [Parameter(Mandatory = $false)]
    [switch]$SkipTenantResolution,

    [Parameter(Mandatory = $false)]
    [string]$EntraLoginHost = "login.microsoftonline.com",

    [Parameter(Mandatory = $false)]
    [switch]$GenerateCommandScripts,

    [Parameter(Mandatory = $false, ParameterSetName = "Live")]
    [switch]$ProcessUsers,

    [Parameter(Mandatory = $false, ParameterSetName = "Live")]
    [string]$Organization
)

$BuildVersion = "26.11.02.2244"


# Hosts that indicate the external organization is hosted in Microsoft 365.
$Script:XtapMicrosoft365HostPattern = '(^|\.)(outlook\.com|outlook\.cn|outlook\.office\.com|office365\.com|office365\.us)$'
# Names used by the Hybrid Configuration Wizard and by admins for on-premises relationships.
$Script:XtapHybridNamePattern = '(?i)on[\s-]*prem|hybrid'
$Script:XtapGuidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
$Script:XtapCalendarSharingActions = @("CalendarSharingFreeBusySimple", "CalendarSharingFreeBusyDetail", "CalendarSharingFreeBusyReviewer")
$Script:XtapDomainTenantCache = @{}
$Script:XtapDomainTenantErrors = @{}
$Script:XtapEntraLoginHost = "login.microsoftonline.com"
$Script:XtapOfflineData = $false

<#
.SYNOPSIS
    Determines whether an endpoint value (URL, host name or URI) points to Microsoft 365.
.OUTPUTS
    $true if Microsoft 365, $false if something else (for example on-premises Exchange),
    $null if the value is empty.
#>
function Test-IsMicrosoft365Endpoint {
    [CmdletBinding()]
    [OutputType([System.Nullable[bool]])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object]$Value
    )

    $text = "$Value".Trim()
    if ([string]::IsNullOrEmpty($text)) {
        return $null
    }

    $hostName = $text
    $parsedUri = $null
    if ([System.Uri]::TryCreate($text, [System.UriKind]::Absolute, [ref]$parsedUri) -and
        -not [string]::IsNullOrEmpty($parsedUri.Host)) {
        $hostName = $parsedUri.Host
    }

    return ($hostName.TrimEnd('/') -match $Script:XtapMicrosoft365HostPattern)
}

<#
.SYNOPSIS
    Classifies where the external organization is hosted based on its endpoints and the relationship name.
.OUTPUTS
    Microsoft365, OnPremisesOrHybrid or Unknown.
#>
function Get-XtapTargetScenario {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [object[]]$Endpoint,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string]$Name
    )

    if ($Name -match $Script:XtapHybridNamePattern) {
        return "OnPremisesOrHybrid"
    }

    $values = @(@($Endpoint) | ForEach-Object { "$_".Trim() } | Where-Object { -not [string]::IsNullOrEmpty($_) })
    if ($values.Count -eq 0) {
        return "Unknown"
    }

    # The on-premises federation application URI always starts with FYDIBOHF25SPDLT.
    if (@($values | Where-Object { $_ -match "FYDIBOHF25SPDLT" }).Count -gt 0) {
        return "OnPremisesOrHybrid"
    }

    $results = @($values | ForEach-Object { Test-IsMicrosoft365Endpoint -Value $_ })
    if ($results -contains $false) {
        return "OnPremisesOrHybrid"
    }

    return "Microsoft365"
}

<#
.SYNOPSIS
    Resolves the Microsoft Entra tenant ID of a domain using the public OpenID Connect metadata endpoint.
.OUTPUTS
    The tenant ID, or $null if the domain isn't a Microsoft Entra domain or can't be resolved.
#>
function Resolve-XtapDomainTenantId {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string]$Domain
    )

    if ([string]::IsNullOrWhiteSpace($Domain)) {
        return $null
    }

    $normalizedDomain = $Domain.Trim().ToLowerInvariant()
    if ($normalizedDomain -notmatch '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$') {
        $Script:XtapDomainTenantErrors[$normalizedDomain] = "The domain is not a valid DNS host name."
        Write-Verbose "Unable to resolve domain [$normalizedDomain]: $($Script:XtapDomainTenantErrors[$normalizedDomain])"
        return $null
    }

    if ($Script:XtapDomainTenantCache.ContainsKey($normalizedDomain)) {
        return $Script:XtapDomainTenantCache[$normalizedDomain]
    }
    if ($Script:XtapOfflineData) {
        $Script:XtapDomainTenantCache[$normalizedDomain] = $null
        $Script:XtapDomainTenantErrors[$normalizedDomain] = "No saved tenant resolution is available for this domain. Collect live data to resolve it."
        return $null
    }

    $tenantId = $null
    try {
        $uri = "https://$($Script:XtapEntraLoginHost)/$normalizedDomain/v2.0/.well-known/openid-configuration"
        $response = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 20 -ErrorAction Stop
        if ("$($response.issuer)" -match '/([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})/') {
            $tenantId = $Matches[1].ToLowerInvariant()
        } else {
            throw "The OpenID issuer did not contain a valid Microsoft Entra tenant ID: $($response.issuer)"
        }
    } catch {
        $Script:XtapDomainTenantErrors[$normalizedDomain] = $_.Exception.Message
        Write-Verbose "Unable to resolve a tenant ID for domain [$normalizedDomain]: $($_.Exception.Message)"
    }

    $Script:XtapDomainTenantCache[$normalizedDomain] = $tenantId
    return $tenantId
}

function Get-XtapDomainTenantResolution {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Domain
    )

    $normalizedDomain = $Domain.Trim().ToLowerInvariant()
    $tenantId = Resolve-XtapDomainTenantId -Domain $normalizedDomain
    $resolved = -not [string]::IsNullOrEmpty($tenantId)
    $resolutionError = ""
    if (-not $resolved) {
        $resolutionError = if ($Script:XtapDomainTenantErrors.ContainsKey($normalizedDomain)) {
            $Script:XtapDomainTenantErrors[$normalizedDomain]
        } else {
            "The domain did not resolve to a Microsoft Entra tenant ID; no detailed lookup error was saved."
        }
    }

    [PSCustomObject]@{
        Domain   = $normalizedDomain
        TenantId = $tenantId
        Status   = if ($resolved) { "Resolved" } else { "Unresolved" }
        Error    = $resolutionError
    }
}

<#
.SYNOPSIS
    Returns the domains of Organization Relationships that point to on-premises or hybrid organizations.
#>
function Get-XtapHybridDomain {
    [CmdletBinding()]
    [OutputType([string[]], [System.Array])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$OrganizationRelationshipAnalysis
    )

    @(@($OrganizationRelationshipAnalysis) | Where-Object { $null -ne $_ -and $_.Scenario -eq "OnPremisesOrHybrid" } |
            ForEach-Object { "$($_.DomainNames)" -split ";" } |
            ForEach-Object { $_.Trim().ToLowerInvariant() } |
            Where-Object { -not [string]::IsNullOrEmpty($_) } |
            Select-Object -Unique)
}

<#
.SYNOPSIS
    Analyzes Get-OrganizationRelationship output and recommends Microsoft 365 Cross-Tenant Access Policy capabilities.
.DESCRIPTION
    Follows "Review your Organization Relationship configurations" from
    https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap
    Status is one of Eligible, Review, NotEligible, Disabled, NothingToMigrate or MailboxMoveOnly.
#>
function Get-XtapOrganizationRelationshipAnalysis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$OrganizationRelationship,

        [Parameter(Mandatory = $false)]
        [switch]$ResolveTenantId
    )

    foreach ($relationship in @($OrganizationRelationship)) {
        if ($null -eq $relationship) { continue }

        $notes = New-Object System.Collections.Generic.List[string]
        $name = "$($relationship.Name)"
        $domains = @(@($relationship.DomainNames) | Where-Object { $null -ne $_ } | ForEach-Object { "$_".Trim() } | Where-Object { -not [string]::IsNullOrEmpty($_) })
        $enabled = $relationship.Enabled -eq $true
        $freeBusyEnabled = $relationship.FreeBusyAccessEnabled -eq $true
        $mailTipsEnabled = $relationship.MailTipsAccessEnabled -eq $true
        $hasSharing = $freeBusyEnabled -or $mailTipsEnabled
        $hasMailboxMove = ($relationship.MailboxMoveEnabled -eq $true) -or
        ("$($relationship.MailboxMoveCapability)" -notin @("", "None"))
        $additionalFeatures = [ordered]@{
            MailboxMove    = $hasMailboxMove
            IdentityMove   = $relationship.IdentityMoveEnabled -eq $true -or
            ("$($relationship.IdentityMoveCapability)" -notin @("", "None"))
            PeopleSearch   = $relationship.PeopleSearchEnabled -eq $true
            ArchiveAccess  = $relationship.ArchiveAccessEnabled -eq $true
            DeliveryReport = $relationship.DeliveryReportEnabled -eq $true
            Photos         = $relationship.PhotosEnabled -eq $true
        }
        $additionalEnabledFunctionalities = @($additionalFeatures.GetEnumerator() |
                Where-Object { $_.Value } | ForEach-Object { $_.Key })
        $hasAdditionalFunctionalitiesAndSharing = $additionalEnabledFunctionalities.Count -gt 0 -and $hasSharing

        $scenario = Get-XtapTargetScenario -Name $name -Endpoint @(
            $relationship.TargetApplicationUri, $relationship.TargetSharingEpr, $relationship.TargetAutodiscoverEpr)

        $freeBusyCapability = ""
        if ($freeBusyEnabled) {
            switch ("$($relationship.FreeBusyAccessLevel)") {
                "AvailabilityOnly" { $freeBusyCapability = "crossTenantCalendarAvailabilityBasic" }
                "LimitedDetails" { $freeBusyCapability = "crossTenantCalendarAvailabilityLimitedDetails" }
                default { $notes.Add("FreeBusyAccessEnabled is True but FreeBusyAccessLevel is [$($relationship.FreeBusyAccessLevel)], so there is no Free/Busy capability to migrate.") }
            }
        }

        $mailTipsCapability = ""
        if ($mailTipsEnabled) {
            switch ("$($relationship.MailTipsAccessLevel)") {
                "Limited" { $mailTipsCapability = "crossTenantMailTipsLimited" }
                "All" { $mailTipsCapability = "crossTenantMailTipsAll" }
                default { $notes.Add("MailTipsAccessEnabled is True but MailTipsAccessLevel is [$($relationship.MailTipsAccessLevel)], so there is no MailTips capability to migrate.") }
            }
        }

        $freeBusyScope = "$($relationship.FreeBusyAccessScope)".Trim()
        $mailTipsScope = "$($relationship.MailTipsAccessScope)".Trim()
        $freeBusyScoped = $freeBusyCapability -ne "" -and -not [string]::IsNullOrEmpty($freeBusyScope)
        $mailTipsScoped = $mailTipsCapability -ne "" -and -not [string]::IsNullOrEmpty($mailTipsScope)
        if ($freeBusyScoped) {
            $notes.Add("FreeBusyAccessScope is [$freeBusyScope]. The generated commands need a security group for this scope. Confirm the scope behaves as expected before disabling the Organization Relationship, otherwise Free/Busy could be over-shared.")
        }

        if ($mailTipsScoped) {
            $notes.Add("MailTipsAccessScope is [$mailTipsScope]. The generated commands need a security group for this scope. Confirm the scope behaves as expected before disabling the Organization Relationship.")
        }

        $hasMailboxMoveAndSharing = $false
        if ($hasMailboxMove -and $hasSharing) {
            $hasMailboxMoveAndSharing = $true
            $notes.Add("This relationship also has mailbox move settings (MailboxMoveEnabled [$($relationship.MailboxMoveEnabled)], MailboxMoveCapability [$($relationship.MailboxMoveCapability)]). Keep it. The generated test and cleanup commands only turn off its Free/Busy and MailTips settings and leave mailbox moves working.")
        }
        $additionalRecommendation = ""
        if ($additionalEnabledFunctionalities.Count -gt 0) {
            $additionalRecommendation = "Additional enabled functionality: $($additionalEnabledFunctionalities -join ', '). Preserve this Organization Relationship. Verify current XTAP capability support before retiring it, and split any functionality that is not covered into a separate relationship if necessary."
            if ($hasAdditionalFunctionalitiesAndSharing) {
                $additionalRecommendation += " The generated test and cleanup commands only turn off Free/Busy and MailTips; they do not disable or remove the relationship."
            }
            if ($hasMailboxMove) {
                $additionalRecommendation += " Cross-tenant mailbox moves have no corresponding XTAP capability."
            }
            $notes.Add($additionalRecommendation)
        }

        $partnerTenantIds = @()
        $unresolvedDomains = @()
        $domainResolutions = @()
        $canAssess = $hasSharing -and $scenario -ne "OnPremisesOrHybrid" -and ($freeBusyCapability -ne "" -or $mailTipsCapability -ne "")
        if ($ResolveTenantId -and $canAssess) {
            foreach ($domain in $domains) {
                $resolution = Get-XtapDomainTenantResolution -Domain $domain
                $domainResolutions += $resolution
                if ($resolution.Status -ne "Resolved") {
                    $unresolvedDomains += $domain
                    $notes.Add("Tenant resolution failed for [$domain]: $($resolution.Error)")
                } else {
                    $partnerTenantIds += $resolution.TenantId
                }
            }

            $partnerTenantIds = @($partnerTenantIds | Select-Object -Unique)
            if ($partnerTenantIds.Count -gt 1) {
                $notes.Add("The domains belong to $($partnerTenantIds.Count) different tenants. One XTAP partner policy is generated for each tenant.")
            }

            if ($unresolvedDomains.Count -gt 0) {
                $notes.Add("Every relationship domain must resolve before migration commands can be generated. Resolve these domains first: $($unresolvedDomains -join ', ').")
            }
        }

        $sharingCapabilityWouldBeEligibleIfEnabled = $canAssess -and $scenario -eq "Microsoft365" -and
        $domains.Count -gt 0 -and (-not $ResolveTenantId -or $unresolvedDomains.Count -eq 0)
        $freeBusyCapabilityIfEnabled = if ($sharingCapabilityWouldBeEligibleIfEnabled) { $freeBusyCapability } else { "" }
        $mailTipsCapabilityIfEnabled = if ($sharingCapabilityWouldBeEligibleIfEnabled) { $mailTipsCapability } else { "" }

        if (-not $enabled) {
            $status = "Disabled"
            $notes.Add("The Organization Relationship is disabled, so it isn't sharing anything today.")
            if ($sharingCapabilityWouldBeEligibleIfEnabled) {
                $notes.Add("If enabled, its configured Free/Busy or MailTips capability appears eligible for XTAP. Scope and additional functionality still require review.")
            } elseif (-not $hasSharing) {
                $notes.Add("No Free/Busy or MailTips sharing is configured to migrate if enabled.")
            } else {
                $notes.Add("Eligibility if enabled is not confirmed. Review the target, domain names, access levels and tenant-resolution diagnostics.")
            }
        } elseif (-not $hasSharing) {
            if ($hasMailboxMove) {
                $status = "MailboxMoveOnly"
                $notes.Add("This relationship is only used for mailbox moves. Don't disable or remove it during the XTAP cleanup.")
            } else {
                $status = "NothingToMigrate"
                $notes.Add("Neither Free/Busy nor MailTips sharing is enabled.")
            }
        } elseif ($scenario -eq "OnPremisesOrHybrid") {
            $status = "NotEligible"
            $notes.Add("The target is on-premises Exchange (hybrid) or a non-Microsoft 365 organization. XTAP only applies between Microsoft 365 organizations, so keep this Organization Relationship.")
        } elseif ($freeBusyCapability -eq "" -and $mailTipsCapability -eq "") {
            $status = "NothingToMigrate"
            $notes.Add("No Free/Busy or MailTips access level maps to an XTAP capability.")
        } elseif ($scenario -eq "Unknown") {
            $status = "Review"
            $notes.Add("Can't tell from TargetApplicationUri, TargetSharingEpr and TargetAutodiscoverEpr whether the target is Microsoft 365. Confirm manually.")
        } elseif ($domains.Count -eq 0) {
            $status = "Review"
            $notes.Add("The relationship has no domain names to map to a Microsoft Entra tenant.")
        } elseif ($ResolveTenantId -and $unresolvedDomains.Count -gt 0) {
            $status = "Review"
            $notes.Add("One or more domains could not be confirmed as Microsoft Entra tenant domains. Ask the external organization for its tenant ID, or confirm it is hosted in Microsoft 365.")
        } else {
            $status = "Eligible"
            if (-not $ResolveTenantId) {
                $notes.Add("Tenant IDs weren't looked up. The generated commands contain a placeholder for the partner tenant ID.")
            }

            $notes.Add("Confirm the external organization has a corresponding Organization Relationship, and that both organizations create complementary XTAP policies for bidirectional sharing.")
        }

        if ($status -notin @("Eligible", "Review")) {
            $freeBusyCapability = ""
            $mailTipsCapability = ""
        }

        [PSCustomObject]@{
            OrganizationRelationship                  = $name
            Enabled                                   = $enabled
            DomainNames                               = $domains -join ";"
            Scenario                                  = $scenario
            Status                                    = $status
            FreeBusyAccessEnabled                     = $freeBusyEnabled
            FreeBusyAccessLevel                       = "$($relationship.FreeBusyAccessLevel)"
            FreeBusyAccessScope                       = if ([string]::IsNullOrEmpty($freeBusyScope)) { "All users" } else { $freeBusyScope }
            FreeBusyScoped                            = $freeBusyScoped
            FreeBusyCapability                        = $freeBusyCapability
            MailTipsAccessEnabled                     = $mailTipsEnabled
            MailTipsAccessLevel                       = "$($relationship.MailTipsAccessLevel)"
            MailTipsAccessScope                       = if ([string]::IsNullOrEmpty($mailTipsScope)) { "All users" } else { $mailTipsScope }
            MailTipsScoped                            = $mailTipsScoped
            MailTipsCapability                        = $mailTipsCapability
            MailboxMoveEnabled                        = $relationship.MailboxMoveEnabled -eq $true
            MailboxMoveCapability                     = "$($relationship.MailboxMoveCapability)"
            HasMailboxMove                            = $hasMailboxMove
            HasMailboxMoveAndSharing                  = $hasMailboxMoveAndSharing
            HasAdditionalEnabledFunctionalities       = $additionalEnabledFunctionalities.Count -gt 0
            AdditionalEnabledFunctionalities          = $additionalEnabledFunctionalities -join ";"
            HasAdditionalFunctionalitiesAndSharing    = $hasAdditionalFunctionalitiesAndSharing
            AdditionalFunctionalitiesRecommendation   = $additionalRecommendation
            SharingCapabilityWouldBeEligibleIfEnabled = $sharingCapabilityWouldBeEligibleIfEnabled
            FreeBusyCapabilityIfEnabled               = $freeBusyCapabilityIfEnabled
            MailTipsCapabilityIfEnabled               = $mailTipsCapabilityIfEnabled
            PartnerTenantIds                          = $partnerTenantIds -join ";"
            MultipleTenants                           = $partnerTenantIds.Count -gt 1
            UnresolvedDomains                         = $unresolvedDomains -join ";"
            DomainTenantResolution                    = @($domainResolutions)
            TargetApplicationUri                      = "$($relationship.TargetApplicationUri)"
            TargetSharingEpr                          = "$($relationship.TargetSharingEpr)"
            TargetAutodiscoverEpr                     = "$($relationship.TargetAutodiscoverEpr)"
            Notes                                     = $notes -join " "
        }
    }
}

<#
.SYNOPSIS
    Analyzes Get-AvailabilityAddressSpace output and recommends Microsoft 365 Cross-Tenant Access Policy capabilities.
.DESCRIPTION
    Follows "Review your Availability Address Space configurations" from
    https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap
#>
function Get-XtapAvailabilityAddressSpaceAnalysis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$AvailabilityAddressSpace,

        [Parameter(Mandatory = $false)]
        [switch]$ResolveTenantId
    )

    foreach ($addressSpace in @($AvailabilityAddressSpace)) {
        if ($null -eq $addressSpace) { continue }

        $notes = New-Object System.Collections.Generic.List[string]
        $accessMethod = "$($addressSpace.AccessMethod)"
        $forestName = "$($addressSpace.ForestName)".Trim()
        $tenantId = "$($addressSpace.TargetTenantId)".Trim()
        $configuredTenantId = $tenantId
        $parsedTenantId = [guid]::Empty
        $targetTenantIdValid = [guid]::TryParse($tenantId, [ref]$parsedTenantId)
        if ($targetTenantIdValid) {
            $tenantId = $parsedTenantId.ToString()
        }
        $resolutionStatus = if ($targetTenantIdValid) { "Provided" } elseif ($configuredTenantId -ne "") { "Invalid" } else { "NotRequired" }
        $resolutionError = if ($resolutionStatus -eq "Invalid") { "TargetTenantId [$configuredTenantId] is not a valid GUID." } else { "" }
        $endpoints = @($addressSpace.TargetAutodiscoverEpr, $addressSpace.TargetServiceEpr, $addressSpace.ProxyUrl)

        if (@($endpoints | Where-Object { "$_" -match "(?i)google\.com" }).Count -gt 0) {
            $scenario = "GoogleWorkspace"
        } elseif (@($endpoints | Where-Object { "$_" -match "FYDIBOHF25SPDLT" }).Count -gt 0) {
            $scenario = "OnPremisesOrHybrid"
        } elseif (-not [string]::IsNullOrEmpty($tenantId) -and -not $targetTenantIdValid) {
            $scenario = "Unknown"
        } elseif ($targetTenantIdValid) {
            $scenario = "Microsoft365"
        } else {
            $scenario = Get-XtapTargetScenario -Endpoint $endpoints
        }

        $capability = ""
        $status = "Review"
        if ($accessMethod -ne "OrgWideFBToken") {
            $status = "NotEligible"
            $notes.Add("Only the OrgWideFBToken access method is functional between two Exchange Online tenants, so this Availability Address Space can't be migrated to XTAP. Keep it.")
        } elseif ($scenario -eq "GoogleWorkspace") {
            $status = "NotEligible"
            $notes.Add("The target is Google Workspace. XTAP only applies between Microsoft 365 organizations. Keep it.")
        } elseif ($scenario -eq "OnPremisesOrHybrid") {
            $status = "NotEligible"
            $notes.Add("The target is on-premises Exchange or a non-Microsoft 365 organization. Keep it.")
        } else {
            if (-not [string]::IsNullOrEmpty($configuredTenantId) -and -not $targetTenantIdValid) {
                $notes.Add($resolutionError)
                $tenantId = ""
            } elseif ($targetTenantIdValid) {
                $resolutionStatus = "Provided"
            } elseif ($ResolveTenantId -and -not [string]::IsNullOrEmpty($forestName)) {
                $resolution = Get-XtapDomainTenantResolution -Domain $forestName
                $tenantId = "$($resolution.TenantId)"
                $resolutionStatus = $resolution.Status
                $resolutionError = $resolution.Error
                if ($resolutionStatus -eq "Unresolved") {
                    $notes.Add("Tenant resolution failed for [$forestName]: $resolutionError")
                }
            } else {
                $resolutionStatus = "Skipped"
            }

            if ([string]::IsNullOrEmpty($tenantId) -or $tenantId -notmatch $Script:XtapGuidPattern) {
                $tenantId = ""
                if ($resolutionStatus -ne "Invalid") {
                    $notes.Add("TargetTenantId is empty or couldn't be resolved. Get the partner tenant ID from the external organization.")
                }
            } elseif ($scenario -eq "Unknown") {
                $notes.Add("The endpoints don't identify the target as Microsoft 365. Confirm manually.")
            } else {
                $status = "Eligible"
            }

            if ($status -eq "Eligible" -or $tenantId -ne "") {
                $capability = "crossTenantCalendarAvailabilityBasic"
                $notes.Add("Migration is optional: Free/Busy through an Availability Address Space doesn't depend on EWS. XTAP adds additional security features and more granular configuration options.")
                $notes.Add("An Availability Address Space can't be temporarily disabled. The generated test script backs it up and removes it, and the rollback script restores it.")
            }
        }

        [PSCustomObject]@{
            AvailabilityAddressSpace = "$($addressSpace.Name)"
            ForestName               = $forestName
            AccessMethod             = $accessMethod
            UseServiceAccount        = $addressSpace.UseServiceAccount -eq $true
            Scenario                 = $scenario
            Status                   = $status
            TargetTenantId           = $tenantId
            ConfiguredTargetTenantId = $configuredTenantId
            TargetTenantIdValid      = $targetTenantIdValid
            ResolvedEntraTenantId    = if ($tenantId -match $Script:XtapGuidPattern) { $tenantId } else { "" }
            TenantResolutionStatus   = $resolutionStatus
            TenantResolutionError    = $resolutionError
            MigrationRecommendation  = "XTAP migration is recommended for additional security features and more granular configuration when eligible, but is not required because of EWS deprecation. Keep existing configuration until eligibility is confirmed."
            RecommendedCapability    = $capability
            TargetServiceEpr         = "$($addressSpace.TargetServiceEpr)"
            TargetAutodiscoverEpr    = "$($addressSpace.TargetAutodiscoverEpr)"
            ProxyUrl                 = "$($addressSpace.ProxyUrl)"
            Notes                    = $notes -join " "
        }
    }
}

<#
.SYNOPSIS
    Analyzes Get-SharingPolicy output and recommends Microsoft 365 Cross-Tenant Access Policy capabilities.
.DESCRIPTION
    Follows "Review your Sharing Policy configurations" from
    https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap
    One row is returned for each access level of each Domains entry.
.PARAMETER SharingPolicyAssignment
    Optional output of Get-EXOMailbox grouped by SharingPolicy (objects with Name and Count).
.PARAMETER HybridDomain
    Domains of on-premises or hybrid Organization Relationships. Rules for these domains are not eligible.
#>
function Get-XtapSharingPolicyAnalysis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$SharingPolicy,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$SharingPolicyAssignment,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]]$HybridDomain,

        [Parameter(Mandatory = $false)]
        [switch]$ResolveTenantId
    )

    $assignmentByName = @{}
    $hasAssignmentData = $null -ne $SharingPolicyAssignment
    foreach ($assignment in @($SharingPolicyAssignment)) {
        if ($null -ne $assignment) {
            $assignmentByName["$($assignment.Name)"] = $assignment.Count
        }
    }

    $hybridDomains = @(@($HybridDomain) | Where-Object { -not [string]::IsNullOrEmpty($_) } | ForEach-Object { $_.Trim().ToLowerInvariant() })

    foreach ($policy in @($SharingPolicy)) {
        if ($null -eq $policy) { continue }

        $policyName = "$($policy.Name)"
        $policyEnabled = $policy.Enabled -eq $true
        $policyDefault = $policy.Default -eq $true
        $assignedCount = $null
        if ($hasAssignmentData) {
            $assignedCount = if ($assignmentByName.ContainsKey($policyName)) { $assignmentByName[$policyName] } else { 0 }
            if ($policyDefault -and $assignmentByName.ContainsKey("")) {
                $assignedCount += $assignmentByName[""]
            }
        }

        foreach ($entry in @(@($policy.Domains) | Where-Object { $null -ne $_ } | ForEach-Object { "$_" })) {
            $parts = $entry -split ":", 2
            $domain = $parts[0].Trim()
            $actions = @()
            if ($parts.Count -gt 1) {
                $actions = @($parts[1].Split(",") | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrEmpty($_) })
            }

            if ($actions.Count -eq 0) {
                $actions = @("")
            }
            $hasContactsSharing = "ContactsSharing" -in $actions
            $contactsSharingAssessment = if ($hasContactsSharing) {
                "ContactsSharing has no identified XTAP equivalent. Preserve this legacy rule until contacts sharing is separately addressed."
            } else { "" }
            $allActionsSupported = @($actions | Where-Object { $_ -notin $Script:XtapCalendarSharingActions }).Count -eq 0

            if ($domain -eq "*") {
                $ruleType = "Wildcard"
            } elseif ($domain -eq "Anonymous") {
                $ruleType = "Anonymous"
            } else {
                $ruleType = "Domain-specific"
            }

            foreach ($action in $actions) {
                $notes = New-Object System.Collections.Generic.List[string]
                $partnerTenantId = ""
                $resolution = "NotApplicable"
                $resolutionError = ""
                $capability = ""
                $status = "Eligible"

                if ($action -in $Script:XtapCalendarSharingActions) {
                    $suffix = $action.Substring("CalendarSharing".Length)
                    $capability = if ($ruleType -eq "Anonymous") { "anonymousCalendarSharing$suffix" } else { "crossTenantCalendarSharing$suffix" }
                } elseif ($action -eq "ContactsSharing") {
                    $status = "NotEligible"
                    $notes.Add("ContactsSharing has no Microsoft 365 Cross-Tenant Access Policy equivalent. Keep this Sharing Policy rule.")
                } else {
                    $status = "NotEligible"
                    $notes.Add("[$action] has no Microsoft 365 Cross-Tenant Access Policy calendar sharing capability, or the Domains entry couldn't be parsed. Keep this rule.")
                }

                if ($status -eq "Eligible") {
                    if ($ruleType -eq "Wildcard") {
                        $notes.Add("Created in the default Cross-Tenant Access Policy.")
                    } elseif ($ruleType -eq "Anonymous") {
                        $notes.Add("Anonymous capabilities can only be set in the default Cross-Tenant Access Policy.")
                    } elseif ($domain.ToLowerInvariant() -in $hybridDomains) {
                        $status = "NotEligible"
                        $capability = ""
                        $notes.Add("This domain belongs to an on-premises or hybrid Organization Relationship, so XTAP doesn't apply. Keep this rule.")
                    } elseif ($ResolveTenantId) {
                        $domainResolution = Get-XtapDomainTenantResolution -Domain $domain
                        $partnerTenantId = "$($domainResolution.TenantId)"
                        $resolutionError = $domainResolution.Error
                        if ([string]::IsNullOrEmpty($partnerTenantId)) {
                            $resolution = "Unresolved"
                            $status = "Review"
                            $notes.Add("The domain didn't resolve to a Microsoft Entra tenant ID. Either it isn't hosted in Microsoft 365, in which case XTAP can't be used, or the lookup failed.")
                            $notes.Add("Tenant resolution failed for [$domain]: $resolutionError")
                        } else {
                            $resolution = "Resolved"
                        }
                    } else {
                        $resolution = "Skipped"
                        $status = "Review"
                        $notes.Add("Tenant ID lookup was skipped, so it isn't confirmed that this domain is hosted in Microsoft 365.")
                    }
                }

                $calendarCapabilityWouldBeEligibleIfEnabled = $status -eq "Eligible"
                $capabilityIfEnabled = if ($calendarCapabilityWouldBeEligibleIfEnabled) { $capability } else { "" }
                if ($hasContactsSharing -and $action -ne "ContactsSharing") {
                    $notes.Add($contactsSharingAssessment)
                }
                if (-not $policyEnabled) {
                    $status = "Disabled"
                    $capability = ""
                    $notes.Add("The Sharing Policy is disabled.")
                    if ($calendarCapabilityWouldBeEligibleIfEnabled) {
                        $notes.Add("If enabled, this calendar-sharing capability appears eligible for XTAP.")
                    } else {
                        $notes.Add("Eligibility if enabled is not confirmed; review the rule and tenant-resolution diagnostics.")
                    }
                } elseif ($hasAssignmentData -and $assignedCount -eq 0) {
                    $notes.Add("The Sharing Policy isn't assigned to any user or shared mailbox.")
                }

                [PSCustomObject]@{
                    SharingPolicy                              = $policyName
                    Enabled                                    = $policyEnabled
                    Default                                    = $policyDefault
                    AssignedMailboxCount                       = $assignedCount
                    Rule                                       = $entry
                    RuleType                                   = $ruleType
                    Domain                                     = $domain
                    AccessLevel                                = $action
                    Status                                     = $status
                    RecommendedCapability                      = $capability
                    PartnerTenantId                            = $partnerTenantId
                    TenantResolution                           = $resolution
                    TenantResolutionError                      = $resolutionError
                    HasContactsSharing                         = $hasContactsSharing
                    ContactsSharingAssessment                  = $contactsSharingAssessment
                    LegacyRuleCanBeRetired                     = $policyEnabled -and $calendarCapabilityWouldBeEligibleIfEnabled -and $allActionsSupported
                    CalendarCapabilityWouldBeEligibleIfEnabled = $calendarCapabilityWouldBeEligibleIfEnabled
                    RecommendedCapabilityIfEnabled             = $capabilityIfEnabled
                    Notes                                      = $notes -join " "
                }
            }
        }
    }
}

<#
.SYNOPSIS
    Collects the sharing configuration from Exchange Online, or imports a JSON bundle.
.DESCRIPTION
    Returns an object with OrganizationRelationship, AvailabilityAddressSpace, SharingPolicy and
    SharingPolicyAssignment properties. Exchange-specific values are normalized for JSON replay.
    The commands used are the ones listed in Part 1 of
    https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap
#>
function Get-XtapSharingConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ImportData,

        [Parameter(Mandatory = $false)]
        [switch]$ProcessUsers,

        [Parameter(Mandatory = $false)]
        [string]$Organization
    )

    $configuration = @{
        OrganizationRelationship = @()
        AvailabilityAddressSpace = @()
        SharingPolicy            = @()
        SharingPolicyAssignment  = $null
        Mode                     = "Offline"
        Metadata                 = $null
        TenantResolution         = @()
    }

    if ([string]::IsNullOrEmpty($ImportData)) {
        $configuration.Mode = "Live"
        foreach ($commandName in @("Get-OrganizationRelationship", "Get-AvailabilityAddressSpace", "Get-SharingPolicy")) {
            if ($null -eq (Get-Command -Name $commandName -ErrorAction SilentlyContinue)) {
                throw "$commandName wasn't found. Connect to Exchange Online PowerShell (Connect-ExchangeOnline) with an account assigned the Organization Management role, then run the script again."
            }
        }

        # Reserved for Microsoft internal use / delegated access, so only pass it to cmdlets that accept it.
        $organizationParameter = @{}
        if (-not [string]::IsNullOrWhiteSpace($Organization)) {
            foreach ($commandName in @("Get-OrganizationRelationship", "Get-AvailabilityAddressSpace", "Get-SharingPolicy")) {
                if (-not (Get-Command -Name $commandName).Parameters.ContainsKey("Organization")) {
                    throw "$commandName doesn't have an -Organization parameter in this session. Connect with access to the target organization instead."
                }
            }

            $organizationParameter = @{ Organization = $Organization }
            Write-Host "Collecting from organization $Organization."
        }

        Write-Host "Collecting Organization Relationships..."
        $configuration.OrganizationRelationship = @(Get-OrganizationRelationship @organizationParameter -ErrorAction Stop |
                ConvertTo-XtapConfigurationItem)
        Write-Host "Collecting Availability Address Spaces..."
        $configuration.AvailabilityAddressSpace = @(Get-AvailabilityAddressSpace @organizationParameter -ErrorAction Stop |
                ConvertTo-XtapConfigurationItem)
        Write-Host "Collecting Sharing Policies..."
        $configuration.SharingPolicy = @(Get-SharingPolicy @organizationParameter -ErrorAction Stop |
                ConvertTo-XtapConfigurationItem)

        $mailboxCommand = $null
        if (-not $ProcessUsers) {
            Write-Host "Skipping the Sharing Policy assignment query. Use -ProcessUsers to count the mailboxes assigned to each Sharing Policy."
        } else {
            # Customers have Get-EXOMailbox. Support sessions (and some others) only have Get-Mailbox.
            $mailboxCommandName = "Get-EXOMailbox"
            if ($null -eq (Get-Command -Name $mailboxCommandName -ErrorAction SilentlyContinue)) {
                $mailboxCommandName = "Get-Mailbox"
            }

            $mailboxCommand = Get-Command -Name $mailboxCommandName -ErrorAction SilentlyContinue
            if ($null -eq $mailboxCommand) {
                Write-Warning "Neither Get-EXOMailbox nor Get-Mailbox was found. Skipping the Sharing Policy assignment query."
            } elseif ($organizationParameter.Count -gt 0 -and -not $mailboxCommand.Parameters.ContainsKey("Organization")) {
                Write-Warning "$mailboxCommandName doesn't have an -Organization parameter in this session. Skipping the Sharing Policy assignment query so mailboxes from the wrong organization aren't counted."
                $mailboxCommand = $null
            }
        }

        if ($null -ne $mailboxCommand) {
            try {
                Write-Host "Counting mailboxes assigned to each Sharing Policy with $mailboxCommandName (this can take a while in large organizations)..."
                $mailboxParameter = @{ ResultSize = "Unlimited"; RecipientTypeDetails = @("UserMailbox", "SharedMailbox"); ErrorAction = "Stop" }
                if ($mailboxCommandName -eq "Get-EXOMailbox") {
                    $mailboxParameter["Properties"] = "SharingPolicy"
                }

                $configuration.SharingPolicyAssignment = @(& $mailboxCommandName @organizationParameter @mailboxParameter |
                        Group-Object -Property SharingPolicy | Select-Object -Property Name, Count)
            } catch {
                Write-Warning "Failed to collect the Sharing Policy assignments: $($_.Exception.Message)"
            }
        }
    } else {
        Write-Host "Importing collected JSON data..."
        $data = Get-Content -LiteralPath $ImportData -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $data -or $data.SchemaVersion -ne 1 -or
            $data.Metadata.ScriptName -ne "CrossTenantAccessPolicyCalendarValidation") {
            throw "ImportData must be a version 1 CrossTenantAccessPolicyCalendarValidation JSON bundle."
        }
        $runNameProperty = $data.Metadata.PSObject.Properties["RunName"]
        $savedRunName = if ($null -ne $runNameProperty) { $runNameProperty.Value } else { $data.Metadata.CustomerName }
        if ($data.Metadata.TenantResolutionSkipped -isnot [bool] -or
            $data.Metadata.EntraLoginHost -isnot [string] -or
            $data.Metadata.EntraLoginHost -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' -or
            [uri]::CheckHostName($data.Metadata.EntraLoginHost) -ne [UriHostNameType]::Dns -or
            ($null -ne $savedRunName -and $savedRunName -isnot [string]) -or
            ($null -ne $data.Metadata.Organization -and $data.Metadata.Organization -isnot [string])) {
            throw "ImportData contains invalid collection metadata."
        }
        $data.Metadata | Add-Member -NotePropertyName RunName -NotePropertyValue $savedRunName -Force

        $requiredProperties = @{
            OrganizationRelationship = @("Name", "DomainNames", "Enabled", "FreeBusyAccessEnabled", "MailTipsAccessEnabled")
            AvailabilityAddressSpace = @("ForestName", "AccessMethod")
            SharingPolicy            = @("Name", "Enabled", "Default", "Domains")
            SharingPolicyAssignment  = @("Name", "Count")
        }
        foreach ($name in @("OrganizationRelationship", "AvailabilityAddressSpace", "SharingPolicy", "SharingPolicyAssignment")) {
            $property = $data.Configuration.PSObject.Properties[$name]
            if ($null -eq $property -or
                ($null -ne $property.Value -and $property.Value -isnot [array]) -or
                ($null -eq $property.Value -and $name -ne "SharingPolicyAssignment")) {
                throw "ImportData has an invalid or missing Configuration.$name collection."
            }
            foreach ($item in $property.Value) {
                if ($item -isnot [PSCustomObject]) {
                    throw "ImportData Configuration.$name must contain configuration objects."
                }
                foreach ($requiredProperty in $requiredProperties[$name]) {
                    if ($null -eq $item.PSObject.Properties[$requiredProperty]) {
                        throw "ImportData Configuration.$name has an item missing $requiredProperty."
                    }
                }
                foreach ($booleanProperty in @("Enabled", "Default", "FreeBusyAccessEnabled", "MailTipsAccessEnabled")) {
                    if ($null -ne $item.PSObject.Properties[$booleanProperty] -and $item.$booleanProperty -isnot [bool]) {
                        throw "ImportData Configuration.$name contains an invalid $booleanProperty value."
                    }
                }
                foreach ($arrayProperty in @("DomainNames", "Domains")) {
                    if ($null -ne $item.PSObject.Properties[$arrayProperty] -and
                        ($item.$arrayProperty -isnot [array] -or @($item.$arrayProperty | Where-Object { $_ -isnot [string] }).Count -gt 0)) {
                        throw "ImportData Configuration.$name contains an invalid $arrayProperty array."
                    }
                }
                if ($name -eq "SharingPolicyAssignment" -and
                    ($item.Count -isnot [long] -and $item.Count -isnot [int] -or $item.Count -lt 0)) {
                    throw "ImportData contains an invalid Sharing Policy mailbox count."
                }
            }
            $configuration[$name] = $property.Value
        }
        if ($data.TenantResolution -isnot [array]) {
            throw "ImportData must contain a TenantResolution array."
        }
        foreach ($entry in $data.TenantResolution) {
            if ($entry -isnot [PSCustomObject] -or $entry.Domain -isnot [string] -or
                $entry.Domain -notmatch '^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$' -or
                $null -eq $entry.PSObject.Properties["TenantId"] -or
                ($null -ne $entry.TenantId -and ($entry.TenantId -isnot [string] -or $entry.TenantId -notmatch $Script:XtapGuidPattern))) {
                throw "ImportData contains an invalid tenant resolution entry."
            }
            $resolutionError = $entry.PSObject.Properties["Error"]
            if ($null -ne $resolutionError -and $null -ne $resolutionError.Value -and
                $resolutionError.Value -isnot [string]) {
                throw "ImportData contains an invalid tenant resolution error."
            }
        }
        $configuration.Metadata = $data.Metadata
        $configuration.TenantResolution = $data.TenantResolution
    }

    [PSCustomObject]$configuration
}

function ConvertTo-XtapConfigurationItem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$InputObject
    )

    process {
        $item = [ordered]@{}
        foreach ($property in $InputObject.PSObject.Properties) {
            $value = $property.Value
            # Exchange domain, enum, URI, and directory identity objects must retain their display values on replay.
            if ($null -eq $value -or $value -is [string] -or $value -is [bool] -or
                $value -is [byte] -or $value -is [int16] -or $value -is [int32] -or
                $value -is [int64] -or $value -is [decimal] -or $value -is [double]) {
                $item[$property.Name] = $value
            } elseif ($value -is [System.Collections.IEnumerable] -and $value -isnot [System.Collections.IDictionary]) {
                $item[$property.Name] = @(ConvertTo-CalendarDiagnosticPlainStringList -Value @($value))
            } else {
                $item[$property.Name] = ConvertTo-CalendarDiagnosticPlainString -Value $value
            }
        }
        [PSCustomObject]$item
    }
}

function ConvertTo-XtapLiteral {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string]$Value
    )

    # PowerShell treats the typographic single quotes as quote characters, so escape them as well.
    $escaped = $Value -replace "([\u2018\u2019\u201A\u201B])", '$1$1'
    $escaped = $escaped -replace "[\r\n]+", " "
    return ConvertTo-CalendarDiagnosticCommandLineValue -Value $escaped
}

function ConvertTo-XtapComment {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string]$Value
    )

    return ("$Value" -replace "[\r\n]+", " ")
}

function Get-XtapCommandScriptHeader {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [string]$Title,
        [string]$RunName,
        [string[]]$Description
    )

    $header = @(
        "# $Title",
        "# Generated by CrossTenantAccessPolicyCalendarValidation.ps1 for run '$(ConvertTo-XtapComment -Value $RunName)' on $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss').",
        "# Review every command before you run it. Nothing in this file runs until you run it."
    )
    foreach ($line in $Description) {
        $header += "# $line"
    }

    return $header
}

<#
.SYNOPSIS
    Generates the ready-to-run command scripts for the items that can be migrated to Microsoft 365 Cross-Tenant Access Policy.
.DESCRIPTION
    Follows Parts 2, 3 and 4 of https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap
    Only Eligible items are included. Values that the script can't know (a partner tenant ID that wasn't looked up,
    or the security group for a scoped relationship) are written as <placeholders>, and the generated commands stop
    with an error if a placeholder isn't replaced.
.OUTPUTS
    An ordered hashtable of file name to script text. A file is only returned if it contains commands.
#>
function Get-XtapCommandScript {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$OrganizationRelationshipAnalysis,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$AvailabilityAddressSpaceAnalysis,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$SharingPolicyAnalysis,

        [Parameter(Mandatory = $false)]
        [string]$RunName = "Calendar Validation",

        [Parameter(Mandatory = $false)]
        [string]$Organization
    )

    $orgArg = ""
    if (-not [string]::IsNullOrWhiteSpace($Organization)) {
        $orgArg = " -Organization $(ConvertTo-XtapLiteral -Value $Organization)"
    }

    $orgRows = @(@($OrganizationRelationshipAnalysis) | Where-Object { $null -ne $_ -and $_.Status -eq "Eligible" })
    $aasRows = @(@($AvailabilityAddressSpaceAnalysis) | Where-Object { $null -ne $_ -and $_.Status -eq "Eligible" })
    $allSharingRows = @(@($SharingPolicyAnalysis) | Where-Object {
            $null -ne $_ -and ($null -eq $_.AssignedMailboxCount -or $_.AssignedMailboxCount -gt 0)
        })
    $sharingRows = @($allSharingRows | Where-Object { $_.Status -eq "Eligible" })

    $trustTenants = New-Object System.Collections.Generic.List[string]
    $freeBusyCalls = New-Object System.Collections.Generic.List[string]
    $mailTipsCalls = New-Object System.Collections.Generic.List[string]
    $sharingCalls = New-Object System.Collections.Generic.List[string]
    $seenCalls = @{}

    function Add-UniqueCall {
        param($List, [string]$Key, [string[]]$Line)
        if (-not $seenCalls.ContainsKey($Key)) {
            $seenCalls[$Key] = $true
            foreach ($l in $Line) { $List.Add($l) }
        }
    }

    foreach ($row in $orgRows) {
        $tenantIds = @("$($row.PartnerTenantIds)" -split ";" | Where-Object { $_ -match $Script:XtapGuidPattern })
        if ($tenantIds.Count -eq 0) {
            $tenantIds = @("<PartnerTenantId for $($row.DomainNames)>")
        }

        foreach ($tenantId in $tenantIds) {
            if (-not $trustTenants.Contains($tenantId)) { $trustTenants.Add($tenantId) }
            $tenantLiteral = ConvertTo-XtapLiteral -Value $tenantId
            $comment = "# Organization Relationship '$(ConvertTo-XtapComment -Value $row.OrganizationRelationship)' ($(ConvertTo-XtapComment -Value $row.DomainNames))"

            foreach ($feature in @(
                    @{ Capability = $row.FreeBusyCapability; Scoped = $row.FreeBusyScoped; Scope = $row.FreeBusyAccessScope; List = $freeBusyCalls },
                    @{ Capability = $row.MailTipsCapability; Scoped = $row.MailTipsScoped; Scope = $row.MailTipsAccessScope; List = $mailTipsCalls })) {
                if ([string]::IsNullOrEmpty($feature.Capability)) { continue }
                $resourceType = "user"
                $resourceId = "All"
                $lines = @($comment)
                if ($feature.Scoped) {
                    $resourceType = "group"
                    $resourceId = "<SecurityGroupObjectId for scope $($feature.Scope)>"
                    $lines += "# The scope [$(ConvertTo-XtapComment -Value $feature.Scope)] was set. Create a mail-enabled security group with the same members and put its object ID below."
                }

                $lines += "Add-XtapCapability -PartnerTenantId $tenantLiteral -Capability $(ConvertTo-XtapLiteral -Value $feature.Capability) -ResourceType $resourceType -ResourceId $(ConvertTo-XtapLiteral -Value $resourceId) -ODataPrefix 'microsoft.graph.'"
                Add-UniqueCall -List $feature.List -Key "$tenantId|$($feature.Capability)|$resourceId" -Line $lines
            }
        }
    }

    foreach ($row in $aasRows) {
        $tenantId = "$($row.TargetTenantId)"
        if (-not $trustTenants.Contains($tenantId)) { $trustTenants.Add($tenantId) }
        Add-UniqueCall -List $freeBusyCalls -Key "$tenantId|$($row.RecommendedCapability)|All" -Line @(
            "# Availability Address Space '$(ConvertTo-XtapComment -Value $row.ForestName)'",
            "Add-XtapCapability -PartnerTenantId $(ConvertTo-XtapLiteral -Value $tenantId) -Capability $(ConvertTo-XtapLiteral -Value $row.RecommendedCapability) -ResourceType user -ResourceId 'All' -ODataPrefix 'microsoft.graph.'")
    }

    $sharingRequests = [ordered]@{}
    foreach ($row in $sharingRows) {
        $resourceId = "<SecurityGroupObjectId for Sharing Policy $($row.SharingPolicy)>"
        $lines = @(
            "# Sharing Policy '$(ConvertTo-XtapComment -Value $row.SharingPolicy)' rule '$(ConvertTo-XtapComment -Value $row.Rule)'",
            "# Put the object ID of a security group containing only the mailboxes using this policy below, including inherited default-policy assignments.")

        $tenantArgument = ""
        $tenantKey = "default"
        if ($row.RuleType -eq "Domain-specific") {
            $tenantId = "$($row.PartnerTenantId)"
            if (-not $trustTenants.Contains($tenantId)) { $trustTenants.Add($tenantId) }
            $tenantArgument = "-PartnerTenantId $(ConvertTo-XtapLiteral -Value $tenantId) "
            $tenantKey = $tenantId
        }

        $key = "$tenantKey|$($row.RecommendedCapability)"
        if (-not $sharingRequests.Contains($key)) {
            $sharingRequests[$key] = @{ TenantArgument = $tenantArgument; Capability = $row.RecommendedCapability; ResourceIds = @(); Comments = @() }
        }
        $sharingRequests[$key].ResourceIds += $resourceId
        $sharingRequests[$key].Comments += $lines
    }
    foreach ($request in $sharingRequests.Values) {
        foreach ($comment in @($request.Comments | Select-Object -Unique)) { $sharingCalls.Add($comment) }
        $resourceLiterals = @($request.ResourceIds | Select-Object -Unique | ForEach-Object { ConvertTo-XtapLiteral -Value $_ }) -join ", "
        $sharingCalls.Add("Add-XtapCapability $($request.TenantArgument)-Capability $(ConvertTo-XtapLiteral -Value $request.Capability) -ResourceType group -ResourceId $resourceLiterals -ODataPrefix '#microsoft.graph.'")
    }

    $scripts = [ordered]@{}
    $hasWildcardSharing = @($sharingRows | Where-Object { $_.RuleType -eq "Wildcard" }).Count -gt 0
    $capabilityHelpers = @(
        'function Get-XtapCapability {',
        '    param([string]$PartnerTenantId, [string]$Capability)',
        '    $items = if ($PartnerTenantId -eq "default") {',
        '        @(Get-MgPolicyCrossTenantAccessPolicyDefaultM365Capability -All -ErrorAction Stop)',
        '    } else {',
        '        @(Get-MgPolicyCrossTenantAccessPolicyPartnerM365Capability -CrossTenantAccessPolicyConfigurationPartnerTenantId $PartnerTenantId -All -ErrorAction Stop)',
        '    }',
        '    $matches = @($items | Where-Object { $_.Name -eq $Capability })',
        '    if ($matches.Count -gt 1) { throw "More than one $Capability capability was returned for $PartnerTenantId. Review manually." }',
        '    if ($matches.Count -eq 1) { return $matches[0] }',
        '}',
        '',
        'function Get-XtapAccessFingerprint {',
        '    param($Access)',
        '    if ($Access.IsAllowed -isnot [bool] -or $null -eq $Access.ResourceScopes) {',
        '        throw "The capability inbound access could not be read. Review manually before making changes."',
        '    }',
        '    $scopes = @{}',
        '    foreach ($name in @("included", "excluded")) {',
        '        $scopes[$name] = @($Access.ResourceScopes.$name | Where-Object { -not [string]::IsNullOrWhiteSpace($_.ResourceId) } | ForEach-Object {',
        '            "$($_.ResourceType):$($_.ResourceId)".ToLowerInvariant()',
        '        } | Sort-Object -Unique)',
        '    }',
        '    [ordered]@{ isAllowed = $Access.IsAllowed; included = $scopes.included; excluded = $scopes.excluded } | ConvertTo-Json -Depth 10 -Compress',
        '}',
        '',
        'function Read-XtapMigrationState {',
        '    param([switch]$Required)',
        '    $tenantId = [string](Get-MgContext).TenantId',
        '    if ($tenantId -notmatch ''^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'') { throw "Cannot identify the connected Graph tenant." }',
        '    if (-not (Test-Path -LiteralPath $script:migrationStatePath)) {',
        '        if ($Required) { throw "The Part 2 capability backup is missing: $script:migrationStatePath. Do not remove capabilities without the original backup." }',
        '        return [PSCustomObject]@{ SchemaVersion = 1; TenantId = $tenantId; RollbackCompleted = $false; Capabilities = @() }',
        '    }',
        '    $state = Get-Content -LiteralPath $script:migrationStatePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop',
        '    if ($state.SchemaVersion -ne 1 -or $state.TenantId -ne $tenantId -or $state.Capabilities -isnot [array] -or $state.RollbackCompleted -isnot [bool]) {',
        '        throw "The Part 2 capability backup is invalid or belongs to a different tenant. Keep the original backup and connect to the correct tenant."',
        '    }',
        '    foreach ($entry in $state.Capabilities) {',
        '        if ($entry.Existed -isnot [bool] -or $entry.Created -isnot [bool] -or [string]::IsNullOrWhiteSpace($entry.Capability) -or [string]::IsNullOrWhiteSpace($entry.PartnerTenantId) -or ($entry.Created -and $entry.CreatedName -ine $entry.Capability)) {',
        '            throw "The Part 2 capability backup contains an invalid entry. Review manually."',
        '        }',
        '    }',
        '    return $state',
        '}',
        '',
        'function Save-XtapMigrationState {',
        '    $temporaryPath = "$script:migrationStatePath.tmp"',
        '    try {',
        '        ConvertTo-Json -InputObject $script:migrationState -Depth 30 -ErrorAction Stop | Set-Content -LiteralPath $temporaryPath -Encoding UTF8 -ErrorAction Stop',
        '        if (Test-Path -LiteralPath $script:migrationStatePath) {',
        '            [System.IO.File]::Replace($temporaryPath, $script:migrationStatePath, [NullString]::Value)',
        '        } else {',
        '            [System.IO.File]::Move($temporaryPath, $script:migrationStatePath)',
        '        }',
        '    } finally {',
        '        if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -ErrorAction Stop }',
        '    }',
        '}',
        '')

    if ($trustTenants.Count -gt 0 -or $sharingCalls.Count -gt 0) {
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($line in (Get-XtapCommandScriptHeader -Title "Part 2 - Create the Microsoft 365 Cross-Tenant Access Policies" -RunName $RunName -Description @(
                    "https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap#part-2--configure-your-new-microsoft-365-cross-tenant-access-policies",
                    "Requires the Microsoft Graph PowerShell SDK. Creating the trust needs Global Administrator.",
                    "Authentication failures stop this script before any policy changes. Resolve the error before rerunning Part 2.",
                    "Capability baselines are saved beside this script in XTAP_Part2_CapabilityBackup.json before creation. Keep this file for rollback.",
                    "Pre-existing capabilities are left unchanged and stop automatic migration; review and merge their scopes manually.",
                    "Do not run Part 2 concurrently or delete its backup to bypass a conflict. After rollback, generate a fresh assessment for a new migration.",
                    "XTAP is an inbound setting. For two-way sharing the external organization must create complementary policies.",
                    "The Microsoft 365 cross-tenant access policy cmdlets can change. Confirm the cmdlet names against the documentation if one isn't found."))) {
            $lines.Add($line)
        }

        $lines.Add("")
        $tenantArg = ""
        if (-not [string]::IsNullOrWhiteSpace($Organization)) {
            $tenantArg = " -TenantId $(ConvertTo-XtapLiteral -Value $Organization)"
        }

        $lines.Add("Connect-MgGraph -Scopes `"Policy.Read.All,Policy.ReadWrite.CrossTenantAccess,Policy.ReadWrite.CrossTenantCapability`"$tenantArg -ContextScope Process -ErrorAction Stop")
        $lines.Add("")
        foreach ($line in $capabilityHelpers) { $lines.Add($line) }
        $lines.Add('$script:migrationStatePath = Join-Path -Path $PSScriptRoot -ChildPath "XTAP_Part2_CapabilityBackup.json"')
        $lines.Add('$script:migrationState = Read-XtapMigrationState')
        $lines.Add('if ($script:migrationState.RollbackCompleted) { throw "This migration was rolled back. Generate a fresh assessment and scripts before migrating again." }')
        $lines.Add("")
        foreach ($line in @(
                'function Assert-XtapInput {',
                '    param([string]$Value, [string]$Name)',
                '    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -match ''^<.*>$'') {',
                '        throw "Replace the $Name placeholder with a real value before you run this command."',
                '    }',
                '}',
                '',
                'function Set-XtapPartnerTrust {',
                '    param([string]$PartnerTenantId)',
                '    Assert-XtapInput -Value $PartnerTenantId -Name "partner tenant ID"',
                '    $inbound = @{ users = @{ accessType = "allowed"; targets = @(@{ target = "AllUsers"; targetType = "user" }) } }',
                '    $existing = $null',
                '    try {',
                '        $existing = Get-MgPolicyCrossTenantAccessPolicyPartner -CrossTenantAccessPolicyConfigurationPartnerTenantId $PartnerTenantId -ErrorAction Stop',
                '    } catch {',
                '        Write-Verbose "No existing partner policy for $PartnerTenantId."',
                '    }',
                '    if ($null -eq $existing) {',
                '        New-MgPolicyCrossTenantAccessPolicyPartner -BodyParameter @{ tenantId = $PartnerTenantId; m365CollaborationInbound = $inbound } -ErrorAction Stop | Out-Null',
                '        Write-Host "Created the Microsoft 365 Collaboration trust for $PartnerTenantId."',
                '    } elseif ($null -eq $existing.AdditionalProperties.m365CollaborationInbound) {',
                '        Update-MgPolicyCrossTenantAccessPolicyPartner -CrossTenantAccessPolicyConfigurationPartnerTenantId $PartnerTenantId -BodyParameter @{ m365CollaborationInbound = $inbound } -ErrorAction Stop | Out-Null',
                '        Write-Host "Enabled the Microsoft 365 Collaboration trust for $PartnerTenantId."',
                '    } else {',
                '        Write-Warning "A Microsoft 365 Collaboration trust already exists for $PartnerTenantId. It was left unchanged. Confirm it allows the users you expect."',
                '    }',
                '}',
                '',
                'function Add-XtapCapability {',
                '    param([string]$PartnerTenantId, [string]$Capability, [string]$ResourceType, [string[]]$ResourceId, [string]$ODataPrefix)',
                '    if ($PSBoundParameters.ContainsKey("PartnerTenantId")) { Assert-XtapInput -Value $PartnerTenantId -Name "partner tenant ID" }',
                '    if ($ResourceId.Count -eq 0) { throw "At least one resource scope is required." }',
                '    $included = @(',
                '        foreach ($id in @($ResourceId | Sort-Object -Unique)) {',
                '            Assert-XtapInput -Value $id -Name "security group"',
                '            @{ resourceId = $id; resourceType = $ResourceType }',
                '        }',
                '    )',
                '    $body = @{',
                '        "@odata.type" = "$ODataPrefix$Capability"',
                '        inboundAccess = @{',
                '            isAllowed = $true',
                '            resourceScopes = @{ included = $included; excluded = @() }',
                '        }',
                '    }',
                '    $target = if ($PSBoundParameters.ContainsKey("PartnerTenantId")) { $PartnerTenantId } else { "the default policy" }',
                '    $targetId = if ($PSBoundParameters.ContainsKey("PartnerTenantId")) { $PartnerTenantId } else { "default" }',
                '    $existing = Get-XtapCapability -PartnerTenantId $targetId -Capability $Capability',
                '    $entries = @($script:migrationState.Capabilities | Where-Object { $_.PartnerTenantId -eq $targetId -and $_.Capability -eq $Capability })',
                '    if ($entries.Count -gt 1) { throw "Duplicate capability backup entries for $Capability on $target. Review manually." }',
                '    if ($entries.Count -eq 0) {',
                '        $entry = [PSCustomObject]@{ PartnerTenantId = $targetId; Capability = $Capability; Existed = ($null -ne $existing); Created = $false; CreatedName = $null; OriginalInboundAccess = $existing.InboundAccess; AppliedInboundAccess = $body.inboundAccess }',
                '        $script:migrationState.Capabilities += $entry',
                '        Save-XtapMigrationState',
                '    } else {',
                '        $entry = $entries[0]',
                '    }',
                '    if ($entry.Existed) { throw "A pre-existing $Capability capability for $target was left unchanged. Review its access and merge scopes manually before migrating." }',
                '    $expected = Get-XtapAccessFingerprint -Access $entry.AppliedInboundAccess',
                '    if ($expected -ne (Get-XtapAccessFingerprint -Access $body.inboundAccess)) { throw "The requested $Capability scope differs from this run''s backup. Review manually." }',
                '    if ($null -ne $existing) {',
                '        if (-not $entry.Created) { throw "The previous creation of $Capability for $target has an uncertain outcome. Review manually; do not adopt or remove it automatically." }',
                '        if ($expected -ne (Get-XtapAccessFingerprint -Access $existing.InboundAccess)) { throw "$Capability for $target changed after this run began. Review manually." }',
                '        Write-Host "$Capability for $target already matches this run. The original backup was preserved."',
                '        return',
                '    }',
                '    try {',
                '        if ($PSBoundParameters.ContainsKey("PartnerTenantId")) {',
                '            $created = New-MgPolicyCrossTenantAccessPolicyPartnerM365Capability -CrossTenantAccessPolicyConfigurationPartnerTenantId $PartnerTenantId -BodyParameter $body -ErrorAction Stop',
                '        } else {',
                '            $created = New-MgPolicyCrossTenantAccessPolicyDefaultM365Capability -BodyParameter $body -ErrorAction Stop',
                '        }',
                '        if ($created.Name -ine $Capability) { throw "Graph did not return the expected created capability. Review the creation outcome manually." }',
                '        $entry.CreatedName = [string]$created.Name',
                '        $entry.Created = $true',
                '        Save-XtapMigrationState',
                '        Write-Host "Created $Capability for $target."',
                '    } catch {',
                '        throw "Failed to create $Capability for $($target): $($_.Exception.Message)"',
                '    }',
                '}',
                '') ) {
            $lines.Add($line)
        }

        $lines.Add("# Microsoft 365 Collaboration trust (once for each external organization)")
        foreach ($tenantId in $trustTenants) {
            if ($tenantId -match "^<" -or $tenantId -match $Script:XtapGuidPattern) {
                $lines.Add("Set-XtapPartnerTrust -PartnerTenantId $(ConvertTo-XtapLiteral -Value $tenantId)")
            }
        }
        if ($hasWildcardSharing) {
            $lines.Add("")
            $lines.Add("# Wildcard calendar sharing uses default capabilities but does not establish collaboration trust.")
            $lines.Add("# Manually inspect Get-MgPolicyCrossTenantAccessPolicyDefault and each intended partner's Get-MgPolicyCrossTenantAccessPolicyPartner result.")
            $lines.Add("# Verify effective m365CollaborationInbound access and user/group scopes, including partner overrides, for every intended Microsoft 365 partner.")
            $lines.Add("# Do not broadly enable default collaboration trust just to migrate a wildcard Sharing Policy.")
            $lines.Add('Write-Warning "Wildcard capabilities have no effect without effective Microsoft 365 Collaboration trust. Manually verify trust and sharing before disabling any legacy policy."')
        }

        foreach ($section in @(
                @{ Title = "Free/Busy"; List = $freeBusyCalls },
                @{ Title = "MailTips"; List = $mailTipsCalls },
                @{ Title = "Calendar Sharing"; List = $sharingCalls })) {
            if ($section.List.Count -gt 0) {
                $lines.Add("")
                $lines.Add("# $($section.Title)")
                foreach ($line in $section.List) { $lines.Add($line) }
            }
        }

        $scripts["XTAP_Part2_CreatePolicies.ps1"] = $lines -join "`r`n"
    }

    # Preserve other functionality while turning off only the sharing settings migrated to XTAP.
    $disableOrgRows = @($orgRows | Where-Object { -not ($_.HasMailboxMoveAndSharing -or $_.HasAdditionalFunctionalitiesAndSharing) })
    $sharingOnlyOrgRows = @($orgRows | Where-Object { $_.HasMailboxMoveAndSharing -or $_.HasAdditionalFunctionalitiesAndSharing })
    $policyNames = @($allSharingRows | Select-Object -ExpandProperty SharingPolicy -Unique)
    $disablePolicies = @($policyNames | Where-Object {
            $name = $_
            $rows = @($allSharingRows | Where-Object { $_.SharingPolicy -eq $name })
            $rows[0].Enabled -and @($rows | Where-Object { $_.Status -ne "Eligible" }).Count -eq 0
        })
    $partialPolicies = @($policyNames | Where-Object {
            $name = $_
            $rows = @($allSharingRows | Where-Object { $_.SharingPolicy -eq $name })
            $rows[0].Enabled -and @($rows | Where-Object { $_.Status -eq "Eligible" }).Count -gt 0 -and
            @($rows | Where-Object { $_.Status -ne "Eligible" }).Count -gt 0
        })

    $hasLegacyTestCommands = $disableOrgRows.Count + $sharingOnlyOrgRows.Count + $aasRows.Count + $disablePolicies.Count -gt 0
    if ($hasLegacyTestCommands -or $scripts.Contains("XTAP_Part2_CreatePolicies.ps1")) {
        $testLines = New-Object System.Collections.Generic.List[string]
        $rollbackLines = New-Object System.Collections.Generic.List[string]
        $cleanupLines = New-Object System.Collections.Generic.List[string]

        foreach ($line in (Get-XtapCommandScriptHeader -Title "Part 3 - Disable the existing configuration to test XTAP" -RunName $RunName -Description @(
                    "https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap#part-3--test-functionality",
                    "Run Part 2 first. Organization Relationships and Availability Address Spaces take precedence over XTAP.",
                    "Applicable XTAP calendar sharing capabilities take precedence over Sharing Policies; calendar sharing can be tested with those policies enabled.",
                    "Manually verify effective Microsoft 365 Collaboration trust, including default settings, partner overrides and user/group scopes, and test the replacement policies.",
                    "Only after verification, run this script with -ReplacementPoliciesVerified. This confirmation does not configure or automatically validate trust.",
                    "Coordinate with the external organization administrators. Both organizations must test at the same time.",
                    "Connect to Exchange Online PowerShell first (Connect-ExchangeOnline). To undo, run XTAP_Part3_Rollback.ps1."))) {
            $testLines.Add($line)
        }

        foreach ($line in (Get-XtapCommandScriptHeader -Title "Part 3 - Roll back: restore legacy sharing and remove this run's new capabilities" -RunName $RunName -Description @(
                    "Connect to Exchange Online PowerShell first (Connect-ExchangeOnline). Microsoft Graph authentication is also required.",
                    "Keep XTAP_Part2_CapabilityBackup.json beside this script. Only capabilities absent before this run and still matching its recorded access are removed.",
                    "Pre-existing capabilities are never overwritten by Part 2 and are left unchanged here. Drift or missing backups stop rollback for manual review.",
                    "Partner policies and collaboration trust created or updated in Part 2 are retained to avoid disrupting other workloads; review trust cleanup separately.",
                    "Legacy settings are restored before removing capabilities. Applicable pre-existing XTAP capabilities will still take precedence over Sharing Policies.",
                    "Only Availability Address Spaces removed by this run are restored from the Part 3 backups. Untouched spaces are skipped.",
                    "Restoration can be retried after partial execution. Missing backups for absent spaces or conflicting existing configuration stop rollback for manual review."))) {
            $rollbackLines.Add($line)
        }

        foreach ($line in (Get-XtapCommandScriptHeader -Title "Part 4 - Remove the old configuration" -RunName $RunName -Description @(
                    "https://learn.microsoft.com/exchange/sharing/migrate-to-m365-xtap#part-4--clean-up-old-configurations",
                    "Only run this after both organizations confirmed that Free/Busy, MailTips and calendar sharing work with XTAP.",
                    "All configuration-changing commands below are commented out. Running this file unchanged makes no changes.",
                    "To perform cleanup, deliberately uncomment the required commands or copy and run them individually.",
                    "Deletion is permanent. Keep the collected JSON bundle and Part 3 rollback script and backups before proceeding.",
                    "Part 3 rollback does not recreate Organization Relationships or Sharing Policies deleted during cleanup.",
                    "Availability Address Spaces were already removed (and backed up) by XTAP_Part3_DisableForTesting.ps1.",
                    "Connect to Exchange Online PowerShell first (Connect-ExchangeOnline)."))) {
            $cleanupLines.Add($line)
        }

        foreach ($line in @(
                '',
                'param([switch]$ReplacementPoliciesVerified)',
                '',
                'if (-not $ReplacementPoliciesVerified) {',
                '    throw "Manually verify effective Microsoft 365 Collaboration trust and replacement policy functionality before disabling legacy sharing. Then rerun with -ReplacementPoliciesVerified."',
                '}',
                '')) {
            $testLines.Add($line)
        }

        $rollbackLines.Add("")
        $rollbackLines.Add('$ErrorActionPreference = "Stop"')
        $rollbackLines.Add("Connect-MgGraph -Scopes `"Policy.Read.All,Policy.ReadWrite.CrossTenantCapability`"$tenantArg -ContextScope Process -ErrorAction Stop")
        foreach ($line in $capabilityHelpers) { $rollbackLines.Add($line) }
        foreach ($line in @(
                '$script:migrationStatePath = Join-Path -Path $PSScriptRoot -ChildPath "XTAP_Part2_CapabilityBackup.json"',
                '$script:migrationState = Read-XtapMigrationState -Required',
                'if ($script:migrationState.RollbackCompleted) { Write-Host "This migration was already rolled back."; return }',
                '$capabilitiesToRemove = @(',
                '    foreach ($entry in $script:migrationState.Capabilities) {',
                '        if ($entry.Existed) { continue }',
                '        $current = Get-XtapCapability -PartnerTenantId $entry.PartnerTenantId -Capability $entry.Capability',
                '        if ($null -eq $current) { continue }',
                '        if (-not $entry.Created) { throw "The creation of $($entry.Capability) has an uncertain outcome. No rollback changes were made. Review manually." }',
                '        if ((Get-XtapAccessFingerprint -Access $current.InboundAccess) -ne (Get-XtapAccessFingerprint -Access $entry.AppliedInboundAccess)) {',
                '            throw "$($entry.Capability) for $($entry.PartnerTenantId) changed after migration. No rollback changes were made. Review manually."',
                '        }',
                '        $entry',
                '    }',
                ')')) {
            $rollbackLines.Add($line)
        }

        if ($disableOrgRows.Count -gt 0) {
            foreach ($list in @($testLines, $rollbackLines, $cleanupLines)) { $list.Add(""); $list.Add("# Organization Relationships") }
            foreach ($row in $disableOrgRows) {
                $nameLiteral = ConvertTo-XtapLiteral -Value $row.OrganizationRelationship
                $testLines.Add("Set-OrganizationRelationship -Identity $nameLiteral -Enabled `$false$orgArg")
                $rollbackLines.Add("Set-OrganizationRelationship -Identity $nameLiteral -Enabled `$true$orgArg")
                $cleanupLines.Add("# Remove-OrganizationRelationship -Identity $nameLiteral -Confirm:`$true$orgArg")
            }
        }

        if ($sharingOnlyOrgRows.Count -gt 0) {
            $note = "# Additional functionality must be preserved, so the relationship stays. Only its Free/Busy and MailTips settings are changed."
            foreach ($list in @($testLines, $rollbackLines, $cleanupLines)) {
                $list.Add("")
                $list.Add("# Organization Relationships with additional functionality")
                $list.Add($note)
            }

            foreach ($row in $sharingOnlyOrgRows) {
                $nameLiteral = ConvertTo-XtapLiteral -Value $row.OrganizationRelationship
                $offSettings = ""
                $onSettings = ""
                if ($row.FreeBusyAccessEnabled) {
                    $offSettings += " -FreeBusyAccessEnabled `$false"
                    $onSettings += " -FreeBusyAccessEnabled `$true -FreeBusyAccessLevel $(ConvertTo-XtapLiteral -Value $row.FreeBusyAccessLevel)"
                    if ($row.FreeBusyScoped) { $onSettings += " -FreeBusyAccessScope $(ConvertTo-XtapLiteral -Value $row.FreeBusyAccessScope)" }
                }

                if ($row.MailTipsAccessEnabled) {
                    $offSettings += " -MailTipsAccessEnabled `$false"
                    $onSettings += " -MailTipsAccessEnabled `$true -MailTipsAccessLevel $(ConvertTo-XtapLiteral -Value $row.MailTipsAccessLevel)"
                    if ($row.MailTipsScoped) { $onSettings += " -MailTipsAccessScope $(ConvertTo-XtapLiteral -Value $row.MailTipsAccessScope)" }
                }

                $testLines.Add("Set-OrganizationRelationship -Identity $nameLiteral$offSettings$orgArg")
                $rollbackLines.Add("Set-OrganizationRelationship -Identity $nameLiteral$onSettings$orgArg")
                $cleanupLines.Add("# Set-OrganizationRelationship -Identity $nameLiteral$offSettings$orgArg")
            }
        }

        if ($aasRows.Count -gt 0) {
            $availabilityHelpers = @(
                '',
                'function Get-XtapAvailabilityConfiguration {',
                '    param($AddressSpace)',
                '    $configuration = [ordered]@{}',
                '    foreach ($name in @("ForestName", "AccessMethod", "ProxyUrl", "TargetAutodiscoverEpr", "TargetServiceEpr", "TargetTenantId")) {',
                '        $configuration[$name] = [string]$AddressSpace.$name',
                '    }',
                '    return $configuration',
                '}',
                '',
                'function Get-XtapAvailabilityAddressSpace {',
                '    param([string]$ForestName, [string]$Organization)',
                '    $p = @{}',
                '    if (-not [string]::IsNullOrEmpty($Organization)) { $p.Organization = $Organization }',
                '    $items = @(Get-AvailabilityAddressSpace @p -ErrorAction Stop | Where-Object { $_.ForestName -eq $ForestName })',
                '    if ($items.Count -gt 1) { throw "More than one Availability Address Space matches $ForestName. Review manually." }',
                '    if ($items.Count -eq 1) { return $items[0] }',
                '}',
                '',
                'function Save-XtapAvailabilityBackup {',
                '    param([string]$Path, $State)',
                '    $temporaryPath = "$Path.tmp"',
                '    try {',
                '        ConvertTo-Json -InputObject $State -Depth 10 -ErrorAction Stop | Set-Content -LiteralPath $temporaryPath -Encoding UTF8 -ErrorAction Stop',
                '        if (Test-Path -LiteralPath $Path) {',
                '            [System.IO.File]::Replace($temporaryPath, $Path, [NullString]::Value)',
                '        } else {',
                '            [System.IO.File]::Move($temporaryPath, $Path)',
                '        }',
                '    } finally {',
                '        if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -ErrorAction Stop }',
                '    }',
                '}',
                '',
                'function Update-XtapAvailabilityAddressSpace {',
                '    param([string]$Path, [string]$ForestName, [string]$Organization, [switch]$Restore)',
                '    $current = Get-XtapAvailabilityAddressSpace -ForestName $ForestName -Organization $Organization',
                '    if (Test-Path -LiteralPath $Path) {',
                '        $state = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop',
                '        if ($state.SchemaVersion -ne 1 -or $state.ForestName -ne $ForestName -or "$($state.Organization)" -ne "$Organization" -or',
                '            $state.Configuration.ForestName -ne $ForestName -or [string]::IsNullOrWhiteSpace($state.Configuration.AccessMethod) -or',
                '            $state.RemovalAttempted -isnot [bool] -or $state.Removed -isnot [bool] -or $state.Restored -isnot [bool]) {',
                '            throw "The Availability Address Space backup for $ForestName is invalid or belongs to a different organization. Review manually."',
                '        }',
                '    } elseif ($Restore) {',
                '        if ($null -eq $current) { throw "The Availability Address Space backup is missing for $ForestName. Review manually." }',
                '        return',
                '    } else {',
                '        if ($null -eq $current) { throw "Cannot back up the missing Availability Address Space $ForestName. Review manually." }',
                '        $state = [PSCustomObject]@{',
                '            SchemaVersion = 1; ForestName = $ForestName; Organization = "$Organization"',
                '            RemovalAttempted = $false; Removed = $false; Restored = $false',
                '            Configuration = Get-XtapAvailabilityConfiguration -AddressSpace $current',
                '        }',
                '        Save-XtapAvailabilityBackup -Path $Path -State $state',
                '    }',
                '    $expected = Get-XtapAvailabilityConfiguration -AddressSpace $state.Configuration | ConvertTo-Json -Compress',
                '    if ($null -ne $current -and (Get-XtapAvailabilityConfiguration -AddressSpace $current | ConvertTo-Json -Compress) -ne $expected) {',
                '        throw "The Availability Address Space $ForestName configuration conflicts with its backup. Review manually."',
                '    }',
                '    $p = @{}',
                '    if (-not [string]::IsNullOrEmpty($Organization)) { $p.Organization = $Organization }',
                '    if ($Restore) {',
                '        if ($null -ne $current) {',
                '            if ($state.Removed -and -not $state.Restored) {',
                '                $state.Restored = $true',
                '                Save-XtapAvailabilityBackup -Path $Path -State $state',
                '            }',
                '            return',
                '        }',
                '        if ($state.Restored -or -not ($state.RemovalAttempted -or $state.Removed)) {',
                '            throw "No pending removal is recorded for the missing Availability Address Space $ForestName. Review manually."',
                '        }',
                '        foreach ($name in @("ForestName", "AccessMethod", "ProxyUrl", "TargetAutodiscoverEpr", "TargetServiceEpr", "TargetTenantId")) {',
                '            if (-not [string]::IsNullOrEmpty($state.Configuration.$name)) { $p[$name] = $state.Configuration.$name }',
                '        }',
                '        Add-AvailabilityAddressSpace @p -ErrorAction Stop',
                '        $state.Removed = $true',
                '        $state.Restored = $true',
                '        Save-XtapAvailabilityBackup -Path $Path -State $state',
                '        return',
                '    }',
                '    if ($state.Restored) { throw "$ForestName was already restored. Generate a fresh assessment before migrating again." }',
                '    if ($null -eq $current) {',
                '        if (-not ($state.RemovalAttempted -or $state.Removed)) { throw "No removal is recorded for the missing Availability Address Space $ForestName. Review manually." }',
                '        $state.Removed = $true',
                '        Save-XtapAvailabilityBackup -Path $Path -State $state',
                '        return',
                '    }',
                '    if ($state.Removed) { throw "The removed Availability Address Space $ForestName has reappeared. Review manually." }',
                '    $state.RemovalAttempted = $true',
                '    Save-XtapAvailabilityBackup -Path $Path -State $state',
                '    Remove-AvailabilityAddressSpace -Identity $ForestName @p -Confirm:$true -ErrorAction Stop',
                '    $remaining = Get-XtapAvailabilityAddressSpace -ForestName $ForestName -Organization $Organization',
                '    if ($null -eq $remaining) {',
                '        $state.Removed = $true',
                '    } elseif ((Get-XtapAvailabilityConfiguration -AddressSpace $remaining | ConvertTo-Json -Compress) -ne $expected) {',
                '        throw "The Availability Address Space $ForestName configuration conflicts with its backup after removal. Review manually."',
                '    } else {',
                '        $state.RemovalAttempted = $false',
                '    }',
                '    Save-XtapAvailabilityBackup -Path $Path -State $state',
                '}')
            foreach ($list in @($testLines, $rollbackLines)) {
                foreach ($line in $availabilityHelpers) { $list.Add($line) }
            }
            $testLines.Add("")
            $testLines.Add("# Availability Address Spaces can't be disabled. Original configuration and removal progress are saved before removal.")
            $rollbackLines.Add("")
            $rollbackLines.Add("# Availability Address Spaces")
            foreach ($row in $aasRows) {
                $safeName = ConvertTo-CalendarDiagnosticFileNameStem -Value $row.ForestName
                $backupName = "AvailabilityAddressSpaceBackup_$safeName.json"
                $backupLiteral = "(Join-Path -Path `$PSScriptRoot -ChildPath $(ConvertTo-XtapLiteral -Value $backupName))"
                $testLines.Add("Update-XtapAvailabilityAddressSpace -Path $backupLiteral -ForestName $(ConvertTo-XtapLiteral -Value $row.ForestName)$orgArg")
                $rollbackLines.Add("Update-XtapAvailabilityAddressSpace -Restore -Path $backupLiteral -ForestName $(ConvertTo-XtapLiteral -Value $row.ForestName)$orgArg")
            }
        }

        if ($disablePolicies.Count -gt 0) {
            foreach ($list in @($testLines, $rollbackLines, $cleanupLines)) { $list.Add(""); $list.Add("# Sharing Policies") }
            foreach ($name in $disablePolicies) {
                $nameLiteral = ConvertTo-XtapLiteral -Value $name
                $hasWildcardRule = @($allSharingRows | Where-Object { $_.SharingPolicy -eq $name -and $_.RuleType -eq "Wildcard" }).Count -gt 0
                $prefix = ""
                if ($hasWildcardRule) {
                    $testLines.Add("# Wildcard rules also cover on-premises and hybrid recipients, which XTAP cannot replace. Keep this policy enabled unless you confirm no such dependencies remain.")
                    $testLines.Add("# Calendar sharing can be tested while this policy stays enabled. Only deliberately uncomment the next command after confirming all dependencies.")
                    $cleanupLines.Add("# Do not remove this wildcard policy if on-premises or hybrid sharing still depends on it.")
                    $prefix = "# "
                }
                $testLines.Add("${prefix}Set-SharingPolicy -Identity $nameLiteral -Enabled `$false$orgArg")
                $rollbackLines.Add("Set-SharingPolicy -Identity $nameLiteral -Enabled `$true$orgArg")
                $cleanupLines.Add("# Keep Sharing Policy '$(ConvertTo-XtapComment -Value $name)' disabled until all mailbox assignments have been removed or reassigned.")
                $cleanupLines.Add("# If this is the default Sharing Policy, select a replacement default policy before removal. Verify the replacement preserves the intended sharing restrictions.")
                $cleanupLines.Add("# Only remove this policy after confirming no mailboxes remain assigned to it and it is no longer the default.")
                $cleanupLines.Add("# Remove-SharingPolicy -Identity $nameLiteral -Confirm:`$true$orgArg")
            }
        }

        foreach ($name in $partialPolicies) {
            $testLines.Add("")
            $testLines.Add("# Not disabled: Sharing Policy '$(ConvertTo-XtapComment -Value $name)' has rules that can't move to XTAP yet (for example ContactsSharing). Disabling it would stop those rules.")
        }

        foreach ($line in @(
                '',
                '# Remove only the new capabilities recorded by Part 2, never a whole partner policy or unrelated capability.',
                'foreach ($entry in $capabilitiesToRemove) {',
                '    if ($entry.PartnerTenantId -eq "default") {',
                '        Remove-MgPolicyCrossTenantAccessPolicyDefaultM365Capability -M365CapabilityBaseName $entry.CreatedName -Confirm:$false -ErrorAction Stop',
                '    } else {',
                '        Remove-MgPolicyCrossTenantAccessPolicyPartnerM365Capability -CrossTenantAccessPolicyConfigurationPartnerTenantId $entry.PartnerTenantId -M365CapabilityBaseName $entry.CreatedName -Confirm:$false -ErrorAction Stop',
                '    }',
                '}',
                '$script:migrationState.RollbackCompleted = $true',
                'Save-XtapMigrationState')) {
            $rollbackLines.Add($line)
        }
        if ($hasLegacyTestCommands) {
            $scripts["XTAP_Part3_DisableForTesting.ps1"] = $testLines -join "`r`n"
        }
        $scripts["XTAP_Part3_Rollback.ps1"] = $rollbackLines -join "`r`n"
        if ($disableOrgRows.Count + $sharingOnlyOrgRows.Count + $disablePolicies.Count -gt 0) {
            $scripts["XTAP_Part4_Cleanup.ps1"] = $cleanupLines -join "`r`n"
        }
    }

    return $scripts
}

function Get-XtapInvocationMetadata {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.InvocationInfo]$InvocationInfo
    )

    $commandName = if ($InvocationInfo.MyCommand -is [System.Management.Automation.ExternalScriptInfo]) {
        $InvocationInfo.MyCommand.Path
    } else {
        $InvocationInfo.MyCommand.Name
    }
    $commandParts = New-Object System.Collections.Generic.List[string]
    $commandParts.Add("& $(ConvertTo-CalendarDiagnosticCommandLineValue -Value $commandName)")
    foreach ($parameterName in ($InvocationInfo.BoundParameters.Keys | Sort-Object)) {
        if ($parameterName -eq "InvocationInfo") { continue }
        $value = $InvocationInfo.BoundParameters[$parameterName]
        if ($value -is [System.Management.Automation.SwitchParameter]) {
            $switchValue = if ($value.IsPresent) { '$true' } else { '$false' }
            $commandParts.Add("-${parameterName}:$switchValue")
        } else {
            $commandParts.Add("-$parameterName $(ConvertTo-CalendarDiagnosticCommandLineValue -Value $value)")
        }
    }
    $userName = [System.Environment]::UserName
    $userDomain = [System.Environment]::UserDomainName

    [PSCustomObject]@{
        CommandLine    = $commandParts -join " "
        InvocationLine = ([string]$InvocationInfo.Line).Trim()
        User           = $(if ([string]::IsNullOrEmpty($userDomain)) { $userName } else { "$userDomain\$userName" })
    }
}

function Write-XtapTextFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text
    )

    # UTF-8 with a BOM so Windows PowerShell 5.1 reads the generated scripts correctly.
    $filePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    [System.IO.File]::WriteAllText($filePath, $Text, (New-Object System.Text.UTF8Encoding($true)))
}

function Get-XtapStatusSummary {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$Analysis
    )

    $rows = @(@($Analysis) | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) {
        return "0"
    }

    $groups = @($rows | Group-Object -Property Status | Sort-Object -Property Name | ForEach-Object { "$($_.Name) $($_.Count)" })
    return "$($rows.Count) ($($groups -join ', '))"
}

<#
.SYNOPSIS
    Builds the plain text summary for tenant administrators and support.
.DESCRIPTION
    Each line that describes an item starts with [Status] so the console writer can color it.
#>
function Get-XtapSummaryLines {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RunName,

        [Parameter(Mandatory = $true)]
        [string]$Mode,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$OrganizationRelationshipAnalysis,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$AvailabilityAddressSpaceAnalysis,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [object[]]$SharingPolicyAnalysis,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]]$GeneratedFile,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyCollection()]
        [string[]]$ReplayCommand,

        [Parameter(Mandatory = $false)]
        [switch]$TenantResolutionSkipped,

        [Parameter(Mandatory = $false)]
        [switch]$ScriptsGenerated,

        [Parameter(Mandatory = $false)]
        [switch]$MailboxCountsMissing
    )

    $orgRows = @(@($OrganizationRelationshipAnalysis) | Where-Object { $null -ne $_ })
    $aasRows = @(@($AvailabilityAddressSpaceAnalysis) | Where-Object { $null -ne $_ })
    $sharingRows = @(@($SharingPolicyAnalysis) | Where-Object { $null -ne $_ })

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("$RunName Cross-Tenant Access Policy Calendar Validation - Summary")
    $lines.Add("=" * 60)
    $lines.Add("Collection mode: $Mode")
    $lines.Add("Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')")
    $lines.Add("")
    $lines.Add("Organization Relationships: $(Get-XtapStatusSummary -Analysis $orgRows)")
    $lines.Add("Availability Address Spaces: $(Get-XtapStatusSummary -Analysis $aasRows)")
    $lines.Add("Sharing Policy rules: $(Get-XtapStatusSummary -Analysis $sharingRows)")
    $lines.Add("Organization Relationships with additional enabled functionality: $(@($orgRows | Where-Object { $_.HasAdditionalEnabledFunctionalities }).Count)")
    $lines.Add("Organization Relationships resolving to multiple tenants: $(@($orgRows | Where-Object { $_.MultipleTenants }).Count)")
    $lines.Add("Unresolved Organization Relationship domains: $(@($orgRows | ForEach-Object { $_.DomainTenantResolution } | Where-Object { $_.Status -eq 'Unresolved' }).Count)")
    if ($aasRows.Count -eq 0) {
        $lines.Add("No Availability Address Spaces found.")
    }

    $lines.Add("")
    $lines.Add("Ready to migrate")
    $lines.Add("----------------")
    $ready = 0
    foreach ($row in @($orgRows | Where-Object { $_.Status -eq "Eligible" })) {
        $ready++
        $capabilities = @($row.FreeBusyCapability, $row.MailTipsCapability) | Where-Object { -not [string]::IsNullOrEmpty($_) }
        $lines.Add("[Eligible] Organization Relationship '$($row.OrganizationRelationship)' ($($row.DomainNames)): $($capabilities -join ', ')")
    }

    foreach ($row in @($aasRows | Where-Object { $_.Status -eq "Eligible" })) {
        $ready++
        $lines.Add("[Eligible] Availability Address Space '$($row.ForestName)': $($row.RecommendedCapability)")
    }

    foreach ($row in @($sharingRows | Where-Object { $_.Status -eq "Eligible" })) {
        $ready++
        $lines.Add("[Eligible] Sharing Policy '$($row.SharingPolicy)' rule '$($row.Rule)': $($row.RecommendedCapability)")
    }

    if ($ready -eq 0) {
        $lines.Add("None.")
    }

    $lines.Add("")
    $lines.Add("Can't be upgraded at this time, and why")
    $lines.Add("-----------------------------------------")
    $blocked = 0
    foreach ($row in @($orgRows | Where-Object { $_.Status -in @("NotEligible", "MailboxMoveOnly") })) {
        $blocked++
        $lines.Add("[$($row.Status)] Organization Relationship '$($row.OrganizationRelationship)' ($($row.DomainNames)): $($row.Notes)")
    }

    foreach ($row in @($aasRows | Where-Object { $_.Status -eq "NotEligible" })) {
        $blocked++
        $lines.Add("[$($row.Status)] Availability Address Space '$($row.ForestName)': $($row.Notes)")
    }

    foreach ($row in @($sharingRows | Where-Object { $_.Status -eq "NotEligible" })) {
        $blocked++
        $lines.Add("[$($row.Status)] Sharing Policy '$($row.SharingPolicy)' rule '$($row.Rule)' [$($row.AccessLevel)]: $($row.Notes)")
    }

    if ($blocked -eq 0) {
        $lines.Add("None.")
    }

    $lines.Add("")
    $lines.Add("Needs a manual check before commands can be generated")
    $lines.Add("-----------------------------------------------------")
    $review = 0
    foreach ($row in @($orgRows | Where-Object { $_.Status -eq "Review" })) {
        $review++
        $lines.Add("[Review] Organization Relationship '$($row.OrganizationRelationship)' ($($row.DomainNames)): $($row.Notes)")
    }

    foreach ($row in @($aasRows | Where-Object { $_.Status -eq "Review" })) {
        $review++
        $lines.Add("[Review] Availability Address Space '$($row.ForestName)': $($row.Notes)")
    }

    foreach ($row in @($sharingRows | Where-Object { $_.Status -eq "Review" })) {
        $review++
        $lines.Add("[Review] Sharing Policy '$($row.SharingPolicy)' rule '$($row.Rule)': $($row.Notes)")
    }

    if ($review -eq 0) {
        $lines.Add("None.")
    }

    $lines.Add("")
    $lines.Add("Disabled configuration - assessment if enabled")
    $lines.Add("----------------------------------------------")
    $disabled = 0
    foreach ($row in @($orgRows | Where-Object { $_.Status -eq "Disabled" })) {
        $disabled++
        $capabilities = @($row.FreeBusyCapabilityIfEnabled, $row.MailTipsCapabilityIfEnabled) |
            Where-Object { -not [string]::IsNullOrEmpty($_) }
        $lines.Add("[Disabled] Organization Relationship '$($row.OrganizationRelationship)': $($row.Notes) Potential capabilities if enabled: $($capabilities -join ', ')")
    }
    foreach ($row in @($sharingRows | Where-Object { $_.Status -eq "Disabled" })) {
        $disabled++
        $lines.Add("[Disabled] Sharing Policy '$($row.SharingPolicy)' rule '$($row.Rule)' [$($row.AccessLevel)]: $($row.Notes) Potential capability if enabled: $($row.RecommendedCapabilityIfEnabled)")
    }
    if ($disabled -eq 0) {
        $lines.Add("None.")
    }

    $lines.Add("")
    $lines.Add("Warnings")
    $lines.Add("--------")
    $warnings = 0
    if ($TenantResolutionSkipped) {
        $warnings++
        $lines.Add("Tenant ID lookup was skipped. Sharing Policy domains need a manual check and the generated commands contain placeholders for tenant IDs.")
    }

    foreach ($row in @($orgRows | Where-Object { $_.HasAdditionalEnabledFunctionalities })) {
        $warnings++
        $lines.Add("'$($row.OrganizationRelationship)': $($row.AdditionalFunctionalitiesRecommendation)")
    }

    foreach ($row in @($orgRows | Where-Object { $_.MultipleTenants })) {
        $warnings++
        $lines.Add("'$($row.OrganizationRelationship)' has domains from several tenants: $($row.PartnerTenantIds)")
    }

    foreach ($row in @($orgRows | Where-Object { $_.Status -eq "Eligible" -and ($_.FreeBusyScoped -or $_.MailTipsScoped) })) {
        $warnings++
        $lines.Add("'$($row.OrganizationRelationship)' is limited to a group. The generated commands need a security group ID. XTAP group scoping may behave differently, so test before you rely on it.")
    }

    $assignedPolicies = @($sharingRows | Where-Object { $_.Enabled -and $_.AssignedMailboxCount -gt 0 } | Select-Object -ExpandProperty SharingPolicy -Unique)
    if ($assignedPolicies.Count -gt 1) {
        $warnings++
        $lines.Add("More than one enabled Sharing Policy is assigned to mailboxes ($($assignedPolicies -join ', ')). Comparable XTAP policies need security groups, so the generated calendar sharing commands contain group placeholders.")
    }
    if (@($sharingRows | Where-Object { $_.Status -eq "Eligible" -and ($null -eq $_.AssignedMailboxCount -or $_.AssignedMailboxCount -gt 0) }).Count -gt 0) {
        $warnings++
        $lines.Add("Generated calendar sharing commands require a security group containing only the mailboxes using each Sharing Policy, including inherited default-policy assignments. Mailbox counts alone do not establish tenant-wide applicability. Policies confirmed to have no assigned mailboxes are excluded from generated scripts.")
    }
    if (@($sharingRows | Where-Object { $_.Status -eq "Eligible" -and $_.RuleType -eq "Wildcard" -and ($null -eq $_.AssignedMailboxCount -or $_.AssignedMailboxCount -gt 0) }).Count -gt 0) {
        $warnings++
        $lines.Add("Wildcard Sharing Policies also cover on-premises and hybrid recipients, which XTAP cannot replace. Their disable commands remain commented out until an administrator confirms no such dependencies remain; calendar sharing can be tested while these policies stay enabled.")
        $lines.Add("Wildcard default capabilities do not establish Microsoft 365 Collaboration trust. Manually verify effective default or partner-specific trust, partner overrides, and user/group scopes for every intended Microsoft 365 partner before disabling legacy sharing. Broad default trust is not enabled by these scripts.")
    }

    foreach ($row in @($orgRows | Where-Object { $_.UnresolvedDomains })) {
        $warnings++
        $lines.Add("'$($row.OrganizationRelationship)' has unresolved domains: $($row.UnresolvedDomains). No migration, test or cleanup commands are generated for this relationship until all domains resolve.")
    }

    foreach ($row in @($sharingRows | Where-Object { $_.HasContactsSharing } |
                Select-Object -Property SharingPolicy, Rule, ContactsSharingAssessment -Unique)) {
        $warnings++
        $lines.Add("Sharing Policy '$($row.SharingPolicy)' rule '$($row.Rule)': $($row.ContactsSharingAssessment)")
    }

    if ($MailboxCountsMissing -and $sharingRows.Count -gt 0) {
        $warnings++
        $lines.Add("The number of mailboxes assigned to each Sharing Policy wasn't collected. Run with -ProcessUsers to identify unused policies. Generated calendar sharing commands use guarded security-group placeholders rather than assuming tenant-wide access.")
    }

    if ($warnings -eq 0) {
        $lines.Add("None.")
    }

    $lines.Add("")
    $lines.Add("Generated files")
    $lines.Add("---------------")
    foreach ($file in @($GeneratedFile)) {
        if (-not [string]::IsNullOrEmpty($file)) { $lines.Add($file) }
    }

    $lines.Add("")
    $lines.Add("Next steps")
    $lines.Add("----------")
    $lines.Add("1. Review the analysis in the JSON bundle and this summary.")
    $hasCreateScript = "XTAP_Part2_CreatePolicies.ps1" -in $GeneratedFile
    $hasTestScript = "XTAP_Part3_DisableForTesting.ps1" -in $GeneratedFile
    $hasRollbackScript = "XTAP_Part3_Rollback.ps1" -in $GeneratedFile
    $hasCleanupScript = "XTAP_Part4_Cleanup.ps1" -in $GeneratedFile
    $nextStep = 2
    if ($hasCreateScript -or $hasTestScript -or $hasRollbackScript -or $hasCleanupScript) {
        if ($hasCreateScript) {
            $lines.Add("$nextStep. Replace any <placeholder> in XTAP_Part2_CreatePolicies.ps1, then run it. Creating the trust needs Global Administrator. Keep XTAP_Part2_CapabilityBackup.json for rollback. Pre-existing capabilities require manual review and are not overwritten. Stop if any command fails; do not disable legacy sharing until effective collaboration trust and replacement policies are verified.")
            $nextStep++
        }
        if ($hasTestScript) {
            $lines.Add("$nextStep. After confirming Part 2 succeeded and manually verifying effective Microsoft 365 Collaboration trust and replacement policy functionality, coordinate with the external organizations, then run XTAP_Part3_DisableForTesting.ps1 -ReplacementPoliciesVerified and test. Leave wildcard Sharing Policies enabled if on-premises or hybrid dependencies remain.")
            $nextStep++
        } else {
            $lines.Add("Automatic disable commands are unavailable for this assessment. Preserve unsupported legacy functionality and plan manual testing before changing the existing configuration.")
        }
        if ($hasRollbackScript) {
            $lines.Add("XTAP_Part3_Rollback.ps1 restores legacy settings and removes only this run's new capabilities using XTAP_Part2_CapabilityBackup.json. Pre-existing capabilities, partner policies and collaboration trust are retained; changed capabilities or uncertain creation outcomes require manual review. Keep all scripts and backups together.")
        } else {
            $lines.Add("Automatic rollback commands are unavailable for this assessment. Plan a manual rollback before changing the existing configuration.")
        }
        if ($hasCleanupScript) {
            $lines.Add("$nextStep. When both sides confirm it works, review XTAP_Part4_Cleanup.ps1. Its configuration-changing commands are commented out; deliberately uncomment the required commands or copy and run them individually. Deletion is permanent.")
        }
    } elseif ($ScriptsGenerated) {
        $lines.Add("2. No command scripts were generated. Review eligibility and mailbox assignments in the analysis; keep the existing configuration until migration prerequisites are satisfied.")
    } else {
        $lines.Add("2. This was an assessment only and no command scripts were created. To get the cmdlets for the eligible items, run again with -GenerateCommandScripts (add -ProcessUsers to count the mailboxes for each Sharing Policy).")
    }

    $lines.Add("Existing Organization Relationships and Availability Address Spaces take precedence over XTAP. Applicable XTAP calendar sharing capabilities take precedence over Sharing Policies, so calendar sharing can be tested while Sharing Policies remain enabled.")

    if (@($ReplayCommand).Count -gt 0) {
        $lines.Add("")
        $lines.Add("Offline-analysis command")
        $lines.Add("--------------------------------")
        foreach ($line in $ReplayCommand) { $lines.Add($line) }
    }

    return $lines.ToArray()
}

function Write-XtapSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string[]]$Line
    )

    foreach ($text in $Line) {
        $color = switch -Regex ($text) {
            "^\[Review\]" { "Yellow" }
            "^\[(NotEligible|MailboxMoveOnly)\]" { "DarkYellow" }
            default { $null }
        }

        if ($color) {
            Write-Host $text -ForegroundColor $color
        } else {
            Write-Host $text
        }
    }
}
# cSpell:ignore Dont

function Invoke-CrossTenantAccessPolicyCalendarValidation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$OutputPath = (Get-Location).Path,

        [Parameter(Mandatory = $false)]
        [string]$RunName,

        [Parameter(Mandatory = $false)]
        [string]$ImportData,

        [Parameter(Mandatory = $false)]
        [switch]$SkipTenantResolution,

        [Parameter(Mandatory = $false)]
        [string]$EntraLoginHost = "login.microsoftonline.com",

        [Parameter(Mandatory = $false)]
        [switch]$ProcessUsers,

        [Parameter(Mandatory = $false)]
        [switch]$GenerateCommandScripts,

        [Parameter(Mandatory = $false)]
        [string]$Organization,

        [Parameter(DontShow)]
        [System.Management.Automation.InvocationInfo]$InvocationInfo = $MyInvocation
    )

    $initialErrors = New-Object 'System.Collections.Generic.HashSet[object]'
    foreach ($runError in @($global:Error)) {
        [void]$initialErrors.Add($runError)
    }
    $invocationMetadata = Get-XtapInvocationMetadata -InvocationInfo $InvocationInfo

    if ($EntraLoginHost -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' -or
        [uri]::CheckHostName($EntraLoginHost) -ne [UriHostNameType]::Dns) {
        throw "EntraLoginHost [$EntraLoginHost] isn't a valid host name."
    }

    $title = "Cross-Tenant Access Policy Calendar Validation"
    $separator = "-" * $title.Length
    Write-XtapSummary -Line @("", $separator, $title, $separator, "")
    $configuration = Get-XtapSharingConfiguration -ImportData $ImportData -ProcessUsers:$ProcessUsers -Organization $Organization
    $Script:XtapDomainTenantCache = @{}
    $Script:XtapDomainTenantErrors = @{}
    $Script:XtapOfflineData = $configuration.Mode -eq "Offline"
    if ($Script:XtapOfflineData) {
        foreach ($entry in $configuration.TenantResolution) {
            $Script:XtapDomainTenantCache[$entry.Domain.ToLowerInvariant()] = $entry.TenantId
            $resolutionError = $entry.PSObject.Properties["Error"]
            if ($null -ne $resolutionError -and -not [string]::IsNullOrEmpty($resolutionError.Value)) {
                $Script:XtapDomainTenantErrors[$entry.Domain.ToLowerInvariant()] = $resolutionError.Value
            }
        }
        $Organization = $configuration.Metadata.Organization
        $EntraLoginHost = $configuration.Metadata.EntraLoginHost
        if (-not $PSBoundParameters.ContainsKey("RunName")) { $RunName = $configuration.Metadata.RunName }
        if (-not $PSBoundParameters.ContainsKey("SkipTenantResolution")) {
            $SkipTenantResolution = [bool]$configuration.Metadata.TenantResolutionSkipped
        }
    }
    $Script:XtapEntraLoginHost = $EntraLoginHost

    $displayName = if ([string]::IsNullOrWhiteSpace($RunName)) { "Calendar Validation" } else { $RunName }
    $safeName = if ([string]::IsNullOrWhiteSpace($RunName)) { "" } else { ConvertTo-CalendarDiagnosticFileNameStem -Value $RunName }
    $filePrefix = if ([string]::IsNullOrWhiteSpace($RunName)) { "" } else { "${safeName}_" }

    $folderName = "{0}XTAP_Calendar_{1:yyyyMMdd_HH.mm.ss}" -f $filePrefix, (Get-Date)
    $resultsPath = Join-Path -Path $OutputPath -ChildPath $folderName
    $folderSuffix = 0
    while (Test-Path -LiteralPath $resultsPath) {
        $folderSuffix++
        $resultsPath = Join-Path -Path $OutputPath -ChildPath "${folderName}_$folderSuffix"
    }
    New-Item -Path $resultsPath -ItemType Directory -ErrorAction Stop | Out-Null
    Write-Host "Results will be saved to $resultsPath"

    $resolve = -not $SkipTenantResolution
    if ($resolve) {
        Write-Host "Looking up tenant IDs for the external domains (use -SkipTenantResolution to skip)..."
    }

    $organizationRelationshipAnalysis = @(Get-XtapOrganizationRelationshipAnalysis -OrganizationRelationship $configuration.OrganizationRelationship -ResolveTenantId:$resolve)
    $hybridDomains = @(Get-XtapHybridDomain -OrganizationRelationshipAnalysis $organizationRelationshipAnalysis)
    $availabilityAddressSpaceAnalysis = @(Get-XtapAvailabilityAddressSpaceAnalysis -AvailabilityAddressSpace $configuration.AvailabilityAddressSpace -ResolveTenantId:$resolve)
    $sharingPolicyAnalysis = @(Get-XtapSharingPolicyAnalysis -SharingPolicy $configuration.SharingPolicy `
            -SharingPolicyAssignment $configuration.SharingPolicyAssignment -HybridDomain $hybridDomains -ResolveTenantId:$resolve)

    $mailboxCountsMissing = $null -eq $configuration.SharingPolicyAssignment
    $commandScripts = [ordered]@{}
    if ($GenerateCommandScripts) {
        if ($mailboxCountsMissing -and $sharingPolicyAnalysis.Count -gt 0) {
            Write-Warning "The mailbox count for each Sharing Policy wasn't collected (-ProcessUsers). The generated sharing commands require security groups matching each policy's mailbox assignments; tenant-wide access is not assumed."
        }

        $commandScripts = Get-XtapCommandScript -OrganizationRelationshipAnalysis $organizationRelationshipAnalysis `
            -AvailabilityAddressSpaceAnalysis $availabilityAddressSpaceAnalysis `
            -SharingPolicyAnalysis $sharingPolicyAnalysis -RunName $displayName -Organization $Organization
        foreach ($fileName in $commandScripts.Keys) {
            Write-XtapTextFile -Path (Join-Path -Path $resultsPath -ChildPath $fileName) -Text $commandScripts[$fileName]
        }
    }

    $summaryName = "${filePrefix}CrossTenantAccessPolicyCalendarValidation_Summary.txt"
    $dataName = "${filePrefix}CrossTenantAccessPolicyCalendarValidation_Data.json"
    $generatedFiles = @($dataName, $summaryName) + @($commandScripts.Keys)

    $replayCommand = @(
        "# Copy this script and the JSON bundle into one folder, then run:",
        ".\CrossTenantAccessPolicyCalendarValidation.ps1 -ImportData $(ConvertTo-XtapLiteral -Value ".\$dataName")"
    )

    $summaryLines = Get-XtapSummaryLines -RunName $displayName -Mode $configuration.Mode `
        -OrganizationRelationshipAnalysis $organizationRelationshipAnalysis `
        -AvailabilityAddressSpaceAnalysis $availabilityAddressSpaceAnalysis `
        -SharingPolicyAnalysis $sharingPolicyAnalysis `
        -GeneratedFile $generatedFiles -ReplayCommand $replayCommand `
        -TenantResolutionSkipped:$SkipTenantResolution `
        -ScriptsGenerated:$GenerateCommandScripts -MailboxCountsMissing:$mailboxCountsMissing
    Write-XtapTextFile -Path (Join-Path -Path $resultsPath -ChildPath $summaryName) -Text ($summaryLines -join "`r`n")

    $data = [ordered]@{
        SchemaVersion    = 1
        Summary          = @($summaryLines)
        Metadata         = [ordered]@{
            ScriptName              = "CrossTenantAccessPolicyCalendarValidation"
            GeneratedUtc            = [DateTime]::UtcNow.ToString("o")
            Mode                    = $configuration.Mode
            RunName                 = $RunName
            Organization            = $Organization
            EntraLoginHost          = $EntraLoginHost
            TenantResolutionSkipped = [bool]$SkipTenantResolution
            CommandLine             = $invocationMetadata.CommandLine
            InvocationLine          = $invocationMetadata.InvocationLine
            User                    = $invocationMetadata.User
        }
        Errors           = @(@($global:Error) |
                Where-Object { -not $initialErrors.Contains($_) } |
                ForEach-Object { ConvertTo-CalendarDiagnosticErrorInfo -ErrorRecord $_ })
        Configuration    = [ordered]@{
            OrganizationRelationship = @($configuration.OrganizationRelationship)
            AvailabilityAddressSpace = @($configuration.AvailabilityAddressSpace)
            SharingPolicy            = @($configuration.SharingPolicy)
            SharingPolicyAssignment  = $configuration.SharingPolicyAssignment
        }
        TenantResolution = @(
            foreach ($domain in ($Script:XtapDomainTenantCache.Keys | Sort-Object)) {
                [PSCustomObject]@{
                    Domain   = $domain
                    TenantId = $Script:XtapDomainTenantCache[$domain]
                    Error    = if ($Script:XtapDomainTenantErrors.ContainsKey($domain)) { $Script:XtapDomainTenantErrors[$domain] } else { "" }
                }
            }
        )
        Analysis         = [ordered]@{
            OrganizationRelationship = $organizationRelationshipAnalysis
            AvailabilityAddressSpace = $availabilityAddressSpaceAnalysis
            SharingPolicy            = $sharingPolicyAnalysis
        }
        CommandScripts   = $commandScripts
        GeneratedFiles   = $generatedFiles
    }
    Write-CalendarDiagnosticJsonFile -InputObject $data -Path (Join-Path -Path $resultsPath -ChildPath $dataName)

    Write-Host ""
    Write-XtapSummary -Line $summaryLines
    Write-Host ""
    Write-Host "Results saved to $resultsPath"
    Write-Host "These files include your sharing configuration, external domains, command line, executing user, and run errors. Review them before sharing them outside your organization."

    [PSCustomObject]@{
        ResultsPath                      = $resultsPath
        DataPath                         = Join-Path -Path $resultsPath -ChildPath $dataName
        Mode                             = $configuration.Mode
        OrganizationRelationshipAnalysis = $organizationRelationshipAnalysis
        AvailabilityAddressSpaceAnalysis = $availabilityAddressSpaceAnalysis
        SharingPolicyAnalysis            = $sharingPolicyAnalysis
        GeneratedFiles                   = $generatedFiles
    }
}

# Shared Calendar diagnostic infrastructure.

function Get-CalendarDiagnosticPermissionIdentity {
    param(
        [AllowNull()]
        [object]$PermissionUser
    )

    foreach ($propertyPath in @(
            @("ADRecipient", "PrimarySmtpAddress"),
            @("RecipientPrincipal", "PrimarySmtpAddress"),
            @("PrimarySmtpAddress")
        )) {
        $value = $PermissionUser
        foreach ($propertyName in $propertyPath) {
            if ($null -eq $value) {
                break
            }
            $property = $value.PSObject.Properties[$propertyName]
            $value = if ($null -ne $property) { $property.Value } else { $null }
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$value)) {
            return ([string]$value).Trim().ToLowerInvariant()
        }
    }

    return ([string]$PermissionUser).Trim().ToLowerInvariant()
}

function ConvertTo-CalendarDiagnosticLogDateTime {
    param(
        [AllowNull()]
        [string]$Text,

        [switch]$PreferDayFirst
    )

    if ([string]::IsNullOrWhiteSpace($Text)) {
        return $null
    }

    # Mailbox diagnostic logs use the administrator's regional format, so try both day-first and month-first layouts.
    [string[]]$dayFirstFormats = @("d/M/yyyy H:mm:ss", "d/M/yyyy h:mm:ss tt", "d/M/yyyy H:mm", "d/M/yyyy h:mm tt", "d/M/yyyy")
    [string[]]$monthFirstFormats = @("M/d/yyyy H:mm:ss", "M/d/yyyy h:mm:ss tt", "M/d/yyyy H:mm", "M/d/yyyy h:mm tt", "M/d/yyyy")
    $orderedFormats = if ($PreferDayFirst) { @($dayFirstFormats, $monthFirstFormats) } else { @($monthFirstFormats, $dayFirstFormats) }
    $invariantCulture = [System.Globalization.CultureInfo]::InvariantCulture
    $parsedValue = [DateTime]::MinValue
    foreach ($formats in $orderedFormats) {
        if ([DateTime]::TryParseExact($Text.Trim(), $formats, $invariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$parsedValue)) {
            return $parsedValue
        }
    }

    if ([DateTime]::TryParse($Text.Trim(), $invariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$parsedValue)) {
        return $parsedValue
    }

    return $null
}

function Get-CalendarDiagnosticLogLineTimestamp {
    param(
        [AllowNull()]
        [string[]]$Line,

        [DateTime]$ReferenceTimeUtc = [DateTime]::UtcNow
    )

    $logLines = @($Line)
    $timestampPattern = '^\s*(?<Text>(?<First>\d{1,2})/(?<Second>\d{1,2})/\d{4}\s+\d{1,2}:\d{2}:\d{2}(?:\s+[AP]M)?),'
    $preferDayFirst = $false
    foreach ($logLine in $logLines) {
        # A first value above 12 can only be a day. Without such a value, month-first is assumed, as in the Exchange default.
        if (($logLine -match $timestampPattern) -and ([int]$Matches["First"] -gt 12)) {
            $preferDayFirst = $true
            break
        }
    }

    $timestamps = [object[]]::new($logLines.Count)
    for ($index = 0; $index -lt $logLines.Count; $index++) {
        if ($logLines[$index] -match $timestampPattern) {
            $timestampText = $Matches["Text"]
            $parsedValue = ConvertTo-CalendarDiagnosticLogDateTime -Text $timestampText -PreferDayFirst:$preferDayFirst
            if (($null -ne $parsedValue) -and ($parsedValue -gt $ReferenceTimeUtc.AddHours(1))) {
                # Prefer the reading that is not in the future when the day and month are ambiguous.
                $parsedValue = ConvertTo-CalendarDiagnosticLogDateTime -Text $timestampText -PreferDayFirst:(-not $preferDayFirst)
            }
            if (($null -ne $parsedValue) -and ($parsedValue -le $ReferenceTimeUtc.AddHours(1))) {
                $timestamps[$index] = [DateTime]::SpecifyKind($parsedValue, [System.DateTimeKind]::Utc)
            }
        }
    }

    return , $timestamps
}

function Get-CalendarDiagnosticLogLatestTimestamp {
    param(
        [AllowNull()]
        [string[]]$Line,

        [DateTime]$ReferenceTimeUtc = [DateTime]::UtcNow
    )

    $latestTimestamp = $null
    foreach ($timestamp in (Get-CalendarDiagnosticLogLineTimestamp -Line $Line -ReferenceTimeUtc $ReferenceTimeUtc)) {
        if (($null -ne $timestamp) -and (($null -eq $latestTimestamp) -or ($timestamp -gt $latestTimestamp))) {
            $latestTimestamp = $timestamp
        }
    }

    return $latestTimestamp
}

function Select-CalendarDiagnosticLogLineWithinDays {
    param(
        [AllowNull()]
        [string[]]$Line,

        [DateTime]$ReferenceTimeUtc = [DateTime]::UtcNow,

        [int]$MaximumAgeDays = 365
    )

    $logLines = @($Line)
    $timestamps = Get-CalendarDiagnosticLogLineTimestamp -Line $logLines -ReferenceTimeUtc $ReferenceTimeUtc
    $cutoff = $ReferenceTimeUtc.AddDays(-$MaximumAgeDays)
    $keptLines = [System.Collections.Generic.List[string]]::new()
    $omittedEntries = 0
    # Lines without a timestamp, such as stack traces, belong to the entry above them.
    $keepEntry = $true
    for ($index = 0; $index -lt $logLines.Count; $index++) {
        if ($null -ne $timestamps[$index]) {
            $keepEntry = ($timestamps[$index] -ge $cutoff)
            if (-not $keepEntry) {
                $omittedEntries++
            }
        }
        if ($keepEntry) {
            $keptLines.Add($logLines[$index])
        }
    }

    return [PSCustomObject]@{
        Line           = @($keptLines)
        OmittedEntries = $omittedEntries
    }
}

function ConvertTo-CalendarDiagnosticCommandLineValue {
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return '$null'
    }

    if ($Value -is [array]) {
        $values = @($Value | ForEach-Object { ConvertTo-CalendarDiagnosticCommandLineValue -Value $_ })
        return "@($($values -join ', '))"
    }

    return "'$(([string]$Value).Replace("'", "''"))'"
}

function ConvertTo-CalendarDiagnosticFileNameStem {
    param(
        [Parameter(Mandatory)]
        [string]$Value,

        [ValidateRange(16, 128)]
        [int]$MaximumLength = 64
    )

    $trimCharacters = [char[]]@(' ', '.')
    $stem = ($Value.Split('@')[0] -replace '[<>:"/\\|?*\x00-\x1F]', '_').Trim($trimCharacters)
    if ([string]::IsNullOrWhiteSpace($stem) -or $stem -in @('.', '..')) {
        return "ResourceMailbox"
    }

    if ($stem.Length -gt $MaximumLength) {
        # Keep long identities (for example, distinguished names) within Windows path limits while staying unique per identity.
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Value.ToLowerInvariant()))
        } finally {
            $sha256.Dispose()
        }
        $hashSuffix = ([System.BitConverter]::ToString($hashBytes, 0, 4) -replace '-', '').ToLowerInvariant()
        $prefix = $stem.Substring(0, $MaximumLength - $hashSuffix.Length - 1).TrimEnd($trimCharacters)
        $stem = "$prefix`_$hashSuffix"
    }
    return $stem
}

function ConvertTo-CalendarDiagnosticSafeErrorText {
    param(
        [AllowNull()]
        [object]$Value,

        [int]$MaximumLength = 2048
    )

    if ($null -eq $Value) {
        return $null
    }

    try {
        $text = [string]$Value
    } catch {
        return $null
    }

    $text = ($text -replace '[\r\n\t]+', ' ').Trim()
    if ($text.Length -gt $MaximumLength) {
        return $text.Substring(0, $MaximumLength)
    }
    return $text
}

function ConvertTo-CalendarDiagnosticPlainString {
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) {
        return $null
    }

    try {
        return [string]$Value
    } catch {
        Write-Verbose "Unable to convert a report value of type '$($Value.GetType().FullName)' to a string."
        return $null
    }
}

function ConvertTo-CalendarDiagnosticPlainStringList {
    param(
        [AllowNull()]
        [object[]]$Value
    )

    return @($Value | ForEach-Object { ConvertTo-CalendarDiagnosticPlainString -Value $_ })
}

function ConvertTo-CalendarDiagnosticErrorInfo {
    param(
        [AllowNull()]
        [object]$ErrorRecord
    )

    $exception = $null
    if ($ErrorRecord -is [System.Exception]) {
        $exception = $ErrorRecord
    } elseif ($null -ne $ErrorRecord) {
        try {
            $exception = $ErrorRecord.PSObject.Properties['Exception'].Value
        } catch {
            $exception = $null
        }
    }

    $message = $null
    $exceptionType = $null
    $innerExceptionMessage = $null
    if ($null -ne $exception) {
        try {
            $message = ConvertTo-CalendarDiagnosticSafeErrorText -Value $exception.Message
        } catch {
            $message = $null
        }
        try {
            $exceptionType = ConvertTo-CalendarDiagnosticSafeErrorText -Value $exception.GetType().FullName -MaximumLength 256
        } catch {
            $exceptionType = $null
        }
        try {
            $innerExceptionMessage = ConvertTo-CalendarDiagnosticSafeErrorText -Value $exception.InnerException.Message -MaximumLength 1024
        } catch {
            $innerExceptionMessage = $null
        }
    }
    if ([string]::IsNullOrEmpty($message) -and $ErrorRecord -is [string]) {
        $message = ConvertTo-CalendarDiagnosticSafeErrorText -Value $ErrorRecord
    }
    if ([string]::IsNullOrEmpty($message)) {
        $message = "Unknown error."
    }

    $category = $null
    $fullyQualifiedErrorId = $null
    if ($null -ne $ErrorRecord) {
        try {
            $category = ConvertTo-CalendarDiagnosticSafeErrorText -Value $ErrorRecord.PSObject.Properties['CategoryInfo'].Value.Category -MaximumLength 256
        } catch {
            $category = $null
        }
        try {
            $fullyQualifiedErrorId = ConvertTo-CalendarDiagnosticSafeErrorText -Value $ErrorRecord.PSObject.Properties['FullyQualifiedErrorId'].Value -MaximumLength 256
        } catch {
            $fullyQualifiedErrorId = $null
        }
    }

    return [PSCustomObject]@{
        message               = $message
        exceptionType         = $exceptionType
        category              = $category
        fullyQualifiedErrorId = $fullyQualifiedErrorId
        innerExceptionMessage = $innerExceptionMessage
    }
}

function Get-CalendarDiagnosticFindingResult {
    param(
        [Parameter(Mandatory)]
        [ValidateSet("Detected", "NotDetected", "NotEvaluated", "NotApplicable")]
        [string]$Status,

        [Parameter(Mandatory)]
        [ValidateSet("Critical", "Error", "Warning", "Information")]
        [string]$Severity
    )

    switch ($Status) {
        "Detected" { if ($Severity -eq "Information") { return "Info" } else { return "Fail" } }
        "NotDetected" { return "Pass" }
        "NotEvaluated" { return "Inconclusive" }
        "NotApplicable" { return "Skipped" }
    }
}

function Add-CalendarDiagnosticFinding {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[object]]$Findings,

        [Parameter(Mandatory)]
        [string]$RuleId,

        [Parameter(Mandatory)]
        [ValidateSet("Critical", "Error", "Warning", "Information")]
        [string]$Severity,

        [Parameter(Mandatory)]
        [ValidateSet("Detected", "NotDetected", "NotEvaluated", "NotApplicable")]
        [string]$Status,

        [Parameter(Mandatory)]
        [string]$Title,

        [AllowNull()]
        [object]$Evidence
    )

    $effectiveEvidence = if ($Status -eq "NotEvaluated") { $null } else { $Evidence }
    $Findings.Add([PSCustomObject]@{
            ruleId   = $RuleId
            severity = $Severity
            status   = $Status
            result   = Get-CalendarDiagnosticFindingResult -Status $Status -Severity $Severity
            title    = $Title
            evidence = $effectiveEvidence
        })
}

function Write-CalendarDiagnosticJsonFile {
    param(
        [Parameter(Mandatory)]
        [object]$InputObject,

        [Parameter(Mandatory)]
        [string]$Path,

        [int]$Depth = 8
    )

    $json = $InputObject | ConvertTo-Json -Depth $Depth -ErrorAction Stop
    # Windows PowerShell escapes the apostrophe, ampersand, and angle brackets as \uXXXX. Both forms are valid JSON, so use the readable
    # characters. An odd run of backslashes before the u means the backslash itself is escaped and must be left alone.
    $json = [regex]::Replace($json, '(?<!\\)((?:\\\\)*)\\u(0027|0026|003c|003e)', {
            param($match)
            $character = switch ($match.Groups[2].Value.ToLowerInvariant()) {
                "0027" { "'" }
                "0026" { "&" }
                "003c" { "<" }
                "003e" { ">" }
            }
            $match.Groups[1].Value + $character
        })
    $jsonFilePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    [System.IO.File]::WriteAllText($jsonFilePath, $json, [System.Text.UTF8Encoding]::new($false))
}




function Confirm-ProxyServer {
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $TargetUri
    )

    Write-Verbose "Calling $($MyInvocation.MyCommand)"
    try {
        $proxyObject = ([System.Net.WebRequest]::GetSystemWebProxy()).GetProxy($TargetUri)
        if ($TargetUri -ne $proxyObject.OriginalString) {
            Write-Verbose "Proxy server configuration detected"
            Write-Verbose $proxyObject.OriginalString
            return $true
        } else {
            Write-Verbose "No proxy server configuration detected"
            return $false
        }
    } catch {
        Write-Verbose "Unable to check for proxy server configuration"
        return $false
    }
}

function WriteErrorInformationBase {
    [CmdletBinding()]
    param(
        [object]$CurrentError = $Error[0],
        [ValidateSet("Write-Host", "Write-Verbose")]
        [string]$Cmdlet
    )

    [string]$errorInformation = [System.Environment]::NewLine + [System.Environment]::NewLine +
    "----------------Error Information----------------" + [System.Environment]::NewLine

    if ($null -ne $CurrentError.OriginInfo) {
        $errorInformation += "Error Origin Info: $($CurrentError.OriginInfo.ToString())$([System.Environment]::NewLine)"
    }

    $errorInformation += "$($CurrentError.CategoryInfo.Activity) : $($CurrentError.ToString())$([System.Environment]::NewLine)"

    if ($null -ne $CurrentError.Exception -and
        $null -ne $CurrentError.Exception.StackTrace) {
        $errorInformation += "Inner Exception: $($CurrentError.Exception.StackTrace)$([System.Environment]::NewLine)"
    } elseif ($null -ne $CurrentError.Exception) {
        $errorInformation += "Inner Exception: $($CurrentError.Exception)$([System.Environment]::NewLine)"
    }

    if ($null -ne $CurrentError.InvocationInfo.PositionMessage) {
        $errorInformation += "Position Message: $($CurrentError.InvocationInfo.PositionMessage)$([System.Environment]::NewLine)"
    }

    if ($null -ne $CurrentError.Exception.SerializedRemoteInvocationInfo.PositionMessage) {
        $errorInformation += "Remote Position Message: $($CurrentError.Exception.SerializedRemoteInvocationInfo.PositionMessage)$([System.Environment]::NewLine)"
    }

    if ($null -ne $CurrentError.ScriptStackTrace) {
        $errorInformation += "Script Stack: $($CurrentError.ScriptStackTrace)$([System.Environment]::NewLine)"
    }

    $errorInformation += "-------------------------------------------------$([System.Environment]::NewLine)$([System.Environment]::NewLine)"

    & $Cmdlet $errorInformation
}

function Write-VerboseErrorInformation {
    [CmdletBinding()]
    param(
        [object]$CurrentError = $Error[0]
    )
    WriteErrorInformationBase $CurrentError "Write-Verbose"
}

function Write-HostErrorInformation {
    [CmdletBinding()]
    param(
        [object]$CurrentError = $Error[0]
    )
    WriteErrorInformationBase $CurrentError "Write-Host"
}

function Invoke-WebRequestWithProxyDetection {
    [CmdletBinding(DefaultParameterSetName = "Default")]
    param (
        [Parameter(Mandatory = $true, ParameterSetName = "Default")]
        [string]
        $Uri,

        [Parameter(Mandatory = $false, ParameterSetName = "Default")]
        [switch]
        $UseBasicParsing,

        [Parameter(Mandatory = $true, ParameterSetName = "ParametersObject")]
        [hashtable]
        $ParametersObject,

        [Parameter(Mandatory = $false, ParameterSetName = "Default")]
        [string]
        $OutFile
    )

    Write-Verbose "Calling $($MyInvocation.MyCommand)"
    if ([System.String]::IsNullOrEmpty($Uri)) {
        $Uri = $ParametersObject.Uri
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if (Confirm-ProxyServer -TargetUri $Uri) {
        $webClient = New-Object System.Net.WebClient
        $webClient.Headers.Add("User-Agent", "PowerShell")
        $webClient.Proxy.Credentials = [System.Net.CredentialCache]::DefaultNetworkCredentials
    }

    if ($null -eq $ParametersObject) {
        $params = @{
            Uri     = $Uri
            OutFile = $OutFile
        }

        if ($UseBasicParsing) {
            $params.UseBasicParsing = $true
        }
    } else {
        $params = $ParametersObject
    }

    try {
        Invoke-WebRequest @params
    } catch {
        Write-VerboseErrorInformation
    }
}

<#
    Determines if the script has an update available.
#>
function Get-ScriptUpdateAvailable {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory = $false)]
        [string]
        $VersionsUrl = "https://github.com/microsoft/CSS-Exchange/releases/latest/download/ScriptVersions.csv"
    )

    $BuildVersion = "26.11.02.2244"

    $scriptName = $script:MyInvocation.MyCommand.Name
    $scriptPath = [IO.Path]::GetDirectoryName($script:MyInvocation.MyCommand.Path)
    $scriptFullName = (Join-Path $scriptPath $scriptName)

    $result = [PSCustomObject]@{
        ScriptName     = $scriptName
        CurrentVersion = $BuildVersion
        LatestVersion  = ""
        UpdateFound    = $false
        Error          = $null
    }

    if ((Get-AuthenticodeSignature -FilePath $scriptFullName).Status -eq "NotSigned") {
        Write-Warning "This script appears to be an unsigned test build. Skipping version check."
    } else {
        try {
            $versionData = [Text.Encoding]::UTF8.GetString((Invoke-WebRequestWithProxyDetection -Uri $VersionsUrl -UseBasicParsing).Content) | ConvertFrom-Csv
            $latestVersion = ($versionData | Where-Object { $_.File -eq $scriptName }).Version
            $result.LatestVersion = $latestVersion
            if ($null -ne $latestVersion) {
                $result.UpdateFound = ($latestVersion -ne $BuildVersion)
            } else {
                Write-Warning ("Unable to check for a script update as no script with the same name was found." +
                    "`r`nThis can happen if the script has been renamed. Please check manually if there is a newer version of the script.")
            }

            Write-Verbose "Current version: $($result.CurrentVersion) Latest version: $($result.LatestVersion) Update found: $($result.UpdateFound)"
        } catch {
            Write-Verbose "Unable to check for updates: $($_.Exception)"
            $result.Error = $_
        }
    }

    return $result
}


function Confirm-Signature {
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory = $true)]
        [string]
        $File
    )

    $IsValid = $false
    $MicrosoftSigningRoot2010 = 'CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    $MicrosoftSigningRoot2011 = 'CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'

    try {
        $sig = Get-AuthenticodeSignature -FilePath $File

        if ($sig.Status -ne 'Valid') {
            Write-Warning "Signature is not trusted by machine as Valid, status: $($sig.Status)."
            throw
        }

        $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.VerificationFlags = "IgnoreNotTimeValid"

        if (-not $chain.Build($sig.SignerCertificate)) {
            Write-Warning "Signer certificate doesn't chain correctly."
            throw
        }

        if ($chain.ChainElements.Count -le 1) {
            Write-Warning "Certificate Chain shorter than expected."
            throw
        }

        $rootCert = $chain.ChainElements[$chain.ChainElements.Count - 1]

        if ($rootCert.Certificate.Subject -ne $rootCert.Certificate.Issuer) {
            Write-Warning "Top-level certificate in chain is not a root certificate."
            throw
        }

        if ($rootCert.Certificate.Subject -ne $MicrosoftSigningRoot2010 -and $rootCert.Certificate.Subject -ne $MicrosoftSigningRoot2011) {
            Write-Warning "Unexpected root cert. Expected $MicrosoftSigningRoot2010 or $MicrosoftSigningRoot2011, but found $($rootCert.Certificate.Subject)."
            throw
        }

        Write-Host "File signed by $($sig.SignerCertificate.Subject)"

        $IsValid = $true
    } catch {
        $IsValid = $false
    }

    $IsValid
}

<#
.SYNOPSIS
    Overwrites the current running script file with the latest version from the repository.
.NOTES
    This function always overwrites the current file with the latest file, which might be
    the same. Get-ScriptUpdateAvailable should be called first to determine if an update is
    needed.

    In many situations, updates are expected to fail, because the server running the script
    does not have internet access. This function writes out failures as warnings, because we
    expect that Get-ScriptUpdateAvailable was already called and it successfully reached out
    to the internet.
#>
function Invoke-ScriptUpdate {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([boolean])]
    param ()

    $scriptName = $script:MyInvocation.MyCommand.Name
    $scriptPath = [IO.Path]::GetDirectoryName($script:MyInvocation.MyCommand.Path)
    $scriptFullName = (Join-Path $scriptPath $scriptName)

    $oldName = [IO.Path]::GetFileNameWithoutExtension($scriptName) + ".old"
    $oldFullName = (Join-Path $scriptPath $oldName)
    $tempFullName = (Join-Path ((Get-Item $env:TEMP).FullName) $scriptName)

    if ($PSCmdlet.ShouldProcess("$scriptName", "Update script to latest version")) {
        try {
            Invoke-WebRequestWithProxyDetection -Uri "https://github.com/microsoft/CSS-Exchange/releases/latest/download/$scriptName" -OutFile $tempFullName
        } catch {
            Write-Warning "AutoUpdate: Failed to download update: $($_.Exception.Message)"
            return $false
        }

        try {
            if (Confirm-Signature -File $tempFullName) {
                Write-Host "AutoUpdate: Signature validated."
                if (Test-Path $oldFullName) {
                    Remove-Item $oldFullName -Force -Confirm:$false -ErrorAction Stop
                }
                Move-Item $scriptFullName $oldFullName
                Move-Item $tempFullName $scriptFullName
                Remove-Item $oldFullName -Force -Confirm:$false -ErrorAction Stop
                Write-Host "AutoUpdate: Succeeded."
                return $true
            } else {
                Write-Warning "AutoUpdate: Signature could not be verified: $tempFullName."
                Write-Warning "AutoUpdate: Update was not applied."
            }
        } catch {
            Write-Warning "AutoUpdate: Failed to apply update: $($_.Exception.Message)"
        }
    }

    return $false
}

<#
    Determines if the script has an update available. Use the optional
    -AutoUpdate switch to make it update itself. Pass -Confirm:$false
    to update without prompting the user. Pass -Verbose for additional
    diagnostic output.

    Returns $true if an update was downloaded, $false otherwise. The
    result will always be $false if the -AutoUpdate switch is not used.
#>
function Test-ScriptVersion {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '', Justification = 'Need to pass through ShouldProcess settings to Invoke-ScriptUpdate')]
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory = $false)]
        [switch]
        $AutoUpdate,
        [Parameter(Mandatory = $false)]
        [string]
        $VersionsUrl = "https://github.com/microsoft/CSS-Exchange/releases/latest/download/ScriptVersions.csv"
    )

    $updateInfo = Get-ScriptUpdateAvailable $VersionsUrl
    if ($updateInfo.UpdateFound) {
        if ($AutoUpdate) {
            return Invoke-ScriptUpdate
        } else {
            Write-Warning "$($updateInfo.ScriptName) $BuildVersion is outdated. Please download the latest, version $($updateInfo.LatestVersion)."
        }
    }

    return $false
}

if ($PSCmdlet.ParameterSetName -eq "Live" -and (Test-ScriptVersion -AutoUpdate)) {
    # Update was downloaded, so stop here.
    Write-Host "Script was updated. Please rerun the command." -ForegroundColor Yellow
    return
}

Write-Verbose "Script Versions: $BuildVersion"

$invokeParameters = @{} + $PSBoundParameters
$invokeParameters["OutputPath"] = $OutputPath
[void](Invoke-CrossTenantAccessPolicyCalendarValidation @invokeParameters -InvocationInfo $MyInvocation)

# SIG # Begin signature block
# MIInUAYJKoZIhvcNAQcCoIInQTCCJz0CAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDMZvBa8CsxjNFz
# 5LnbM2QNGv9ykf1GmEbs4kvwg2v8dKCCDMkwggYEMIID7KADAgECAhMzAAACHPrN
# xZvoL37EAAAAAAIcMA0GCSqGSIb3DQEBCwUAMFcxCzAJBgNVBAYTAlVTMR4wHAYD
# VQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xKDAmBgNVBAMTH01pY3Jvc29mdCBD
# b2RlIFNpZ25pbmcgUENBIDIwMjQwHhcNMjYwNDE2MTg1OTQxWhcNMjcwNDE1MTg1
# OTQxWjB0MQswCQYDVQQGEwJVUzETMBEGA1UECBMKV2FzaGluZ3RvbjEQMA4GA1UE
# BxMHUmVkbW9uZDEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMR4wHAYD
# VQQDExVNaWNyb3NvZnQgQ29ycG9yYXRpb24wggEiMA0GCSqGSIb3DQEBAQUAA4IB
# DwAwggEKAoIBAQDVsZfgOKmM31HPfoWOoNEiw0SlCiIxUMC0I9NMWbucKOw/e9lP
# oAoehQVu6SG65V4EPzrYsnBnFPNoi4/HoOdjhz1qkrEt4I6tEcxXU6oOeY9zGveC
# /3iBeuhLYxM3M/PkcUoebF+Nednm8OkdSPoDu8imViHPQq/8CQUu0WRR4rE+dMRf
# rpVqfmNi2qWCX94T4MsepijGVkwE//tJg0ryAiYdHT34LSnlG/RSBZmQRGWZ5g8j
# qnKjRParSqMft1gvjuUTVgtWNZfgcLFSK5Wa0myrq8OPcgTGGsRgun+tnSS+IxDT
# xVsAPH1OzvPjwomguByhUe/OcvUN0D5Wmp7xAgMBAAGjggGqMIIBpjAOBgNVHQ8B
# Af8EBAMCB4AwHwYDVR0lBBgwFgYKKwYBBAGCN0wIAQYIKwYBBQUHAwMwHQYDVR0O
# BBYEFNoH7a2YDjOSwpkp6DHcmUS7J+0yMFQGA1UdEQRNMEukSTBHMS0wKwYDVQQL
# EyRNaWNyb3NvZnQgSXJlbGFuZCBPcGVyYXRpb25zIExpbWl0ZWQxFjAUBgNVBAUT
# DTIzMDAxMis1MDc1NjkwHwYDVR0jBBgwFoAUf1k/VCHarU/vBeXmo9ctBpQSCDEw
# YAYDVR0fBFkwVzBVoFOgUYZPaHR0cDovL3d3dy5taWNyb3NvZnQuY29tL3BraW9w
# cy9jcmwvTWljcm9zb2Z0JTIwQ29kZSUyMFNpZ25pbmclMjBQQ0ElMjAyMDI0LmNy
# bDBtBggrBgEFBQcBAQRhMF8wXQYIKwYBBQUHMAKGUWh0dHA6Ly93d3cubWljcm9z
# b2Z0LmNvbS9wa2lvcHMvY2VydHMvTWljcm9zb2Z0JTIwQ29kZSUyMFNpZ25pbmcl
# MjBQQ0ElMjAyMDI0LmNydDAMBgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4IC
# AQAUnEqhaRXe0T3hIJjvdQErEkrA/7bByjn6t5IArODkkRjzkYwtKMc2yYj2quaN
# rLutWw2YZcngKPy1b71YyDJQTy4NDRwaSh9Tw5thrk3NmcPrAHia5vtcBJ1CgtKK
# 7mQbIcQ22d/N3813ayCDDFewu1+jsZmX+r/aTEqaOM4TVxVtRSkuCy8nAXKuChOK
# Li/zA4XuH8iEYqIsj2YoNaeSxVmeGiERXpKdo3dDmYi0kO5w2D8VS4c3+9h6gElY
# BaAAg/dYErBg27qT3vv0zRDJhJufvCNylA8S7/+8H5E/PV5cng6na9VV/w9OV3qu
# uND6zdGa2EX38Glp50F9AIQk3p2xXmcvorDeM4XJ7UlWYBi6g80J1SSOQnInCYFE
# msfUNn3+1AaTJKSJL83quKArTac2pKhu0Yzzzrzo6HrsRiQKzpnRBb1/dMa6P3hz
# 75XbMRBctNsFhZC07WCmjExdLg2eHW5uV0TY8D5+6wozJf7vF3+WHkYPO85Z+BC6
# U4FkNbYNycZ9cE4j1tXRdyDCfml6c0HWPHjNVDObrv9lKt3qUqFpX38VCqVCyNOO
# 1UcXfQiVjJw32U2WUKZjt/neJKHEBsm9kFsLuWzkQ53+qcaSaytmsCnk2gOglrlD
# 5d3kKyvvAw+rzm0lT8K38P6PLxfZQHhu4W8dV7Av8N2ZmDCCBr0wggSloAMCAQIC
# EzMAAAA5O7Y3Gb8GHWcAAAAAADkwDQYJKoZIhvcNAQEMBQAwgYgxCzAJBgNVBAYT
# AlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAwDgYDVQQHEwdSZWRtb25kMR4wHAYD
# VQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xMjAwBgNVBAMTKU1pY3Jvc29mdCBS
# b290IENlcnRpZmljYXRlIEF1dGhvcml0eSAyMDExMB4XDTI0MDgwODIwNTQxOFoX
# DTM2MDMyMjIyMTMwNFowVzELMAkGA1UEBhMCVVMxHjAcBgNVBAoTFU1pY3Jvc29m
# dCBDb3Jwb3JhdGlvbjEoMCYGA1UEAxMfTWljcm9zb2Z0IENvZGUgU2lnbmluZyBQ
# Q0EgMjAyNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBANgBnB7jOMeq
# lRYHNa265v4IY9fH8TKhemHfPINe1gpLaV3dhg324WwH06LcHbpnsBukCDNitryo
# 0dtS/EW6I/yEL/bLSY8hKpbfQuWusBPr9qazYcDxCW/qnjb5JsI1s8bNOg3bVATv
# QVL4tcf03aTycsz8QeCdM0l/yHRObJ9QqazM1r6VPEOJ7LL+uEEb73w6QCuhs89a
# 1uv1zerOYMnsneRRwCbpyW11IcggU0cRKDDq1pjVJzIbIF6+oiXXbReOsgeI8zu1
# FyQfK0fVkaya8SmVHQ/tOf23mZ4W9k0Ri22QW9p3UgSC5OUDktKxxcCmGL6tXLfO
# GSWHIIV4YrTJTT6PNty5REojHJuZHArkF9VnHTERWoTjAzfI3kP+5b4alUdhgAZ7
# ttOu1bVnXfHaqPYl2rPs20ji03LOVWsh/radgE17es5hL+t6lV0eVHrVhsssROWJ
# uz2MXMCt7iw7lFPG9LXKGjsmonn2gotGdHIuEg5JnJMJVmixd5LRlkmgYRZKzhxS
# CwyoGIq0PhaA7Y+VPct5pCHkijcIIDm0nlkK+0KyepolcqGm0T/GYQRMhHJlGOOm
# VQop36wUVUYklUy++vDWeEgEo4s7hxN6mIbf2MSIQ/iIfMZgJxC69oukMUXCrOC3
# SkE/xIkgpfl22MM1itkZ35nNXkMolU1lAgMBAAGjggFOMIIBSjAOBgNVHQ8BAf8E
# BAMCAYYwEAYJKwYBBAGCNxUBBAMCAQAwHQYDVR0OBBYEFH9ZP1Qh2q1P7wXl5qPX
# LQaUEggxMBkGCSsGAQQBgjcUAgQMHgoAUwB1AGIAQwBBMA8GA1UdEwEB/wQFMAMB
# Af8wHwYDVR0jBBgwFoAUci06AjGQQ7kUBU7h6qfHMdEjiTQwWgYDVR0fBFMwUTBP
# oE2gS4ZJaHR0cDovL2NybC5taWNyb3NvZnQuY29tL3BraS9jcmwvcHJvZHVjdHMv
# TWljUm9vQ2VyQXV0MjAxMV8yMDExXzAzXzIyLmNybDBeBggrBgEFBQcBAQRSMFAw
# TgYIKwYBBQUHMAKGQmh0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2kvY2VydHMv
# TWljUm9vQ2VyQXV0MjAxMV8yMDExXzAzXzIyLmNydDANBgkqhkiG9w0BAQwFAAOC
# AgEAFJQfOChP7onn6fLIMKrSlN1WYKwDFgAddymOUO3FrM8d7B/W/iQ6DxXsDn7D
# 5W4wMwYeLystcEqfkjz4NURRgazyMu5yRzQh4LqjA4tStTcJh1opExo7nn5PuPBY
# nbu0+THSuVHTe0VTTPVhily/piFrDo3axQ9P4C+Ol5yet+2gTfekICS5xS+cYfSI
# vgn0JksVBVMYVI5QFu/qhnLhsEFEUzG8fvv0hjgkO+lkpV9ty6GkN4vdnd7ya6Q6
# aR9y34aiM1qmxaxBi6OUnyNl6fkuun/diTFnYDLTppOkr/mg5WSfCiDVMNCxtj4w
# PKC5OmHm1DQIt/MNokbbH3UGsFP1QbzsLocuSqLCvH09Io3fDPTmscR9Y75G4qX7
# RTX8AdBPo0I6OEojf39zuFZt0qOHm65YWQE69cZM2ueE1MB05dNNgHK9gTE7zKvK
# /fg8B2qjW88MT/WF5V5uvZGtqa9FSL2RazArA+rDPuf6JGYz4HpgMZHB4S6szWSK
# YBv0VisCzfxgeU+dquXW9bd0auYlOB58DPcOYKdc3Se94g+xL4pcEhbB54JOgAkw
# YTu/9dLeH2pDqeJZAABVDWRQCaXfO5LgyKwKCLYXpigrZYCjUSBcr+Ve8PFWMhVT
# Ql0v4q8J/AUmQN5W4n101cY2L4A7GTQG1h32HHAvfQESWP0xghndMIIZ2QIBATBu
# MFcxCzAJBgNVBAYTAlVTMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24x
# KDAmBgNVBAMTH01pY3Jvc29mdCBDb2RlIFNpZ25pbmcgUENBIDIwMjQCEzMAAAIc
# +s3Fm+gvfsQAAAAAAhwwDQYJYIZIAWUDBAIBBQCggZAwGQYJKoZIhvcNAQkDMQwG
# CisGAQQBgjcCAQQwLwYJKoZIhvcNAQkEMSIEIBMmKg31wVF/z41vL9sVXpcOWUuP
# E+2n1l3HXFp9oIQCMEIGCisGAQQBgjcCAQwxNDAyoBSAEgBNAGkAYwByAG8AcwBv
# AGYAdKEagBhodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20wDQYJKoZIhvcNAQEBBQAE
# ggEAGxRQOawsYtvMbj5BfiUE0el6+PYQB5x2M85Fuc2TUyfsHy3k7eq2WxlkDl1Y
# Bob0bvJCgZoetrqvyCi5t4Ov5xj6r2WtdRN8o0zcPOlUfd0G+uhffqtJBkSAMYv/
# U5eTdigW5YcTe2UnQhC857ZbL6olDkfSphEC93LQkiNwcMTDHPaqfsUbnl13Pval
# 7DgAJGSarz6f5dJNXc2cMlJXs4GlH+1SrTFS4jfLCCLI4DEQxkluJW8AyIUMUPcu
# rgMLsugO8lmUB9hn4uC8sjcV67kGxGtjW/6XHEisUhe1E4JPrgpwgggLLVspIizp
# YFaCkFV8/UOyFFbabIt4nzVlbaGCF60wghepBgorBgEEAYI3AwMBMYIXmTCCF5UG
# CSqGSIb3DQEHAqCCF4YwgheCAgEDMQ8wDQYJYIZIAWUDBAIBBQAwggFaBgsqhkiG
# 9w0BCRABBKCCAUkEggFFMIIBQQIBAQYKKwYBBAGEWQoDATAxMA0GCWCGSAFlAwQC
# AQUABCCuLJah2RHHgr7s/U9hRGQpSJztg//GyJp97IFq0UoZeQIGawmGbPy/GBMy
# MDI2MTIwODE5MDkwOS4yNTZaMASAAgH0oIHZpIHWMIHTMQswCQYDVQQGEwJVUzET
# MBEGA1UECBMKV2FzaGluZ3RvbjEQMA4GA1UEBxMHUmVkbW9uZDEeMBwGA1UEChMV
# TWljcm9zb2Z0IENvcnBvcmF0aW9uMS0wKwYDVQQLEyRNaWNyb3NvZnQgSXJlbGFu
# ZCBPcGVyYXRpb25zIExpbWl0ZWQxJzAlBgNVBAsTHm5TaGllbGQgVFNTIEVTTjo2
# RjFBLTA1RTAtRDk0NzElMCMGA1UEAxMcTWljcm9zb2Z0IFRpbWUtU3RhbXAgU2Vy
# dmljZaCCEfswggcoMIIFEKADAgECAhMzAAACMxBftzbaqEBSAAEAAAIzMA0GCSqG
# SIb3DQEBCwUAMHwxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAw
# DgYDVQQHEwdSZWRtb25kMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24x
# JjAkBgNVBAMTHU1pY3Jvc29mdCBUaW1lLVN0YW1wIFBDQSAyMDEwMB4XDTI2MTAx
# NTE4Mzc0MFoXDTI4MDExMTE4Mzc0MFowgdMxCzAJBgNVBAYTAlVTMRMwEQYDVQQI
# EwpXYXNoaW5ndG9uMRAwDgYDVQQHEwdSZWRtb25kMR4wHAYDVQQKExVNaWNyb3Nv
# ZnQgQ29ycG9yYXRpb24xLTArBgNVBAsTJE1pY3Jvc29mdCBJcmVsYW5kIE9wZXJh
# dGlvbnMgTGltaXRlZDEnMCUGA1UECxMeblNoaWVsZCBUU1MgRVNOOjZGMUEtMDVF
# MC1EOTQ3MSUwIwYDVQQDExxNaWNyb3NvZnQgVGltZS1TdGFtcCBTZXJ2aWNlMIIC
# IjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAvJeYUpkXCzUl9TgLYm5Z20zo
# 1Yt1XXD87sEzAs5mcGBr6rM3uo4i5fMAfljkijJfwY3ypfnBuPX8IYS/SKq5k3q0
# Z2BzrVzMLMLTA81OPNgU/HspMj9wd/AxEuz7A0wH5vivLQWOribIaX5Efp4OFt3v
# S1FS2bDNL8ojhv1v+yVKRX0WAmcN1j1lGKl/7qgPd2fJnQJAbMVS6NjAW16l7gLJ
# YrFET/D9glQNAt0ZoNvtNhWQH3TxoOvtHl3VVFZpbpdbotXMdLb031/DTXBVcVwc
# KE+z29ZzKul/ZQf1xyBQFbvqEbsjeBplOoYwlIfnZsnExCvpza3mGK9F49UIjR4F
# g98DkOAy145xkiTG/lO1AWcBo5k6IgniKePSeus4TROMEFDh9/TrK7Shx4PFvLQY
# TsN088WtIBd1nM/Ab0XWPlBpoKJN2tVCJs/t7L7t7r0WnHdhiqNcM7CdUAgWwrcI
# yRHhNfHFoR8tZmXG+D1XDcVD832wLqTxfhEZDZf6MOWyFM/p75pVdpUjMK6L7BRt
# Lqmq7+3sltGgVTuCy23OTvKMzZ0MgzzSIQ57/XIZyyUl6VpaEBR8vjxIjVfPCgSW
# UISK9jNatLFHQeZJmQ0YZbEmhBNFGbcHI+lSXrTXiVJQ65U9VdpK5Q+iD4GWvzTo
# NN3bsjiqRGZ1cn0z0gUCAwEAAaOCAUkwggFFMB0GA1UdDgQWBBQ03ANXWvlTdHvR
# /foC/vNWzgmesjAfBgNVHSMEGDAWgBSfpxVdAF5iXYP05dJlpxtTNRnpcjBfBgNV
# HR8EWDBWMFSgUqBQhk5odHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL2Ny
# bC9NaWNyb3NvZnQlMjBUaW1lLVN0YW1wJTIwUENBJTIwMjAxMCgxKS5jcmwwbAYI
# KwYBBQUHAQEEYDBeMFwGCCsGAQUFBzAChlBodHRwOi8vd3d3Lm1pY3Jvc29mdC5j
# b20vcGtpb3BzL2NlcnRzL01pY3Jvc29mdCUyMFRpbWUtU3RhbXAlMjBQQ0ElMjAy
# MDEwKDEpLmNydDAMBgNVHRMBAf8EAjAAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMI
# MA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG9w0BAQsFAAOCAgEAVBdJbvLNhLsdPPzE
# hg+/bkLJeRDxAcsUg/npuOGDq8SCzm7jXTCjm8ZTENfAxH/2guw/nrBZLOe5kLbP
# j3gPLgYm9k9GOsBhswMi48rtl6V0gb1OOckVQQkCSQXyjyOsjIzIgpIexnufffaw
# OeDC5t2rrMpOvx1mtqVnfNZIGMpygpoGh5qbF/P74uhNuaM52UEA3+VxXUf9dSUP
# 9LgYzY4kLHrnJulkSQ6QHixMa2ImGNYiGP7ftpe8k8dkvjbGzTouoljlqCqHiJmY
# rjPl68x9rPr3+kilKuemvawyLtQ6zb0WzvSKLSv6LvE8DbmuAecnbR8CjDNyeKiV
# qnyY7YVKh8xcKXGv20MWFViRNrJwD662RmKjOrrpfEi+LzTVffR7FB9ITRnflMCb
# oRiPIm4unHv7zKGFDP2e7QoW17dAy0QGGBeR40Ux/zDFU2YCRMB80OxUYEgmp6jH
# 06dIWeR65b/wAm2yb2h0ka4bgSe77B5L/eZFRi2WwY7f7BFC36Hp/fXkMMo5Q8XH
# EDQfQtUHWY3xRD1sCiRUT0g9JvA9U2+tRh/UXr+rnHW91EIW2xqrEwLCnwrR6Yqm
# H4VK4LSQJ85/mtrDzE0wKOhBcZCPgKSFYxYTXDIXg5q1xeE32Y8i1BYYq3GdG7uX
# U7tTnNE3WcLtI2idcLTdyBtXoZowggdxMIIFWaADAgECAhMzAAAAFcXna54Cm0mZ
# AAAAAAAVMA0GCSqGSIb3DQEBCwUAMIGIMQswCQYDVQQGEwJVUzETMBEGA1UECBMK
# V2FzaGluZ3RvbjEQMA4GA1UEBxMHUmVkbW9uZDEeMBwGA1UEChMVTWljcm9zb2Z0
# IENvcnBvcmF0aW9uMTIwMAYDVQQDEylNaWNyb3NvZnQgUm9vdCBDZXJ0aWZpY2F0
# ZSBBdXRob3JpdHkgMjAxMDAeFw0yMTA5MzAxODIyMjVaFw0zMDA5MzAxODMyMjVa
# MHwxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAwDgYDVQQHEwdS
# ZWRtb25kMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xJjAkBgNVBAMT
# HU1pY3Jvc29mdCBUaW1lLVN0YW1wIFBDQSAyMDEwMIICIjANBgkqhkiG9w0BAQEF
# AAOCAg8AMIICCgKCAgEA5OGmTOe0ciELeaLL1yR5vQ7VgtP97pwHB9KpbE51yMo1
# V/YBf2xK4OK9uT4XYDP/XE/HZveVU3Fa4n5KWv64NmeFRiMMtY0Tz3cywBAY6GB9
# alKDRLemjkZrBxTzxXb1hlDcwUTIcVxRMTegCjhuje3XD9gmU3w5YQJ6xKr9cmmv
# Haus9ja+NSZk2pg7uhp7M62AW36MEBydUv626GIl3GoPz130/o5Tz9bshVZN7928
# jaTjkY+yOSxRnOlwaQ3KNi1wjjHINSi947SHJMPgyY9+tVSP3PoFVZhtaDuaRr3t
# pK56KTesy+uDRedGbsoy1cCGMFxPLOJiss254o2I5JasAUq7vnGpF1tnYN74kpEe
# HT39IM9zfUGaRnXNxF803RKJ1v2lIH1+/NmeRd+2ci/bfV+AutuqfjbsNkz2K26o
# ElHovwUDo9Fzpk03dJQcNIIP8BDyt0cY7afomXw/TNuvXsLz1dhzPUNOwTM5TI4C
# vEJoLhDqhFFG4tG9ahhaYQFzymeiXtcodgLiMxhy16cg8ML6EgrXY28MyTZki1ug
# poMhXV8wdJGUlNi5UPkLiWHzNgY1GIRH29wb0f2y1BzFa/ZcUlFdEtsluq9QBXps
# xREdcu+N+VLEhReTwDwV2xo3xwgVGD94q0W29R6HXtqPnhZyacaue7e3PmriLq0C
# AwEAAaOCAd0wggHZMBIGCSsGAQQBgjcVAQQFAgMBAAEwIwYJKwYBBAGCNxUCBBYE
# FCqnUv5kxJq+gpE8RjUpzxD/LwTuMB0GA1UdDgQWBBSfpxVdAF5iXYP05dJlpxtT
# NRnpcjBcBgNVHSAEVTBTMFEGDCsGAQQBgjdMg30BATBBMD8GCCsGAQUFBwIBFjNo
# dHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpb3BzL0RvY3MvUmVwb3NpdG9yeS5o
# dG0wEwYDVR0lBAwwCgYIKwYBBQUHAwgwGQYJKwYBBAGCNxQCBAweCgBTAHUAYgBD
# AEEwCwYDVR0PBAQDAgGGMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0jBBgwFoAU1fZW
# y4/oolxiaNE9lJBb186aGMQwVgYDVR0fBE8wTTBLoEmgR4ZFaHR0cDovL2NybC5t
# aWNyb3NvZnQuY29tL3BraS9jcmwvcHJvZHVjdHMvTWljUm9vQ2VyQXV0XzIwMTAt
# MDYtMjMuY3JsMFoGCCsGAQUFBwEBBE4wTDBKBggrBgEFBQcwAoY+aHR0cDovL3d3
# dy5taWNyb3NvZnQuY29tL3BraS9jZXJ0cy9NaWNSb29DZXJBdXRfMjAxMC0wNi0y
# My5jcnQwDQYJKoZIhvcNAQELBQADggIBAJ1VffwqreEsH2cBMSRb4Z5yS/ypb+pc
# FLY+TkdkeLEGk5c9MTO1OdfCcTY/2mRsfNB1OW27DzHkwo/7bNGhlBgi7ulmZzpT
# Td2YurYeeNg2LpypglYAA7AFvonoaeC6Ce5732pvvinLbtg/SHUB2RjebYIM9W0j
# VOR4U3UkV7ndn/OOPcbzaN9l9qRWqveVtihVJ9AkvUCgvxm2EhIRXT0n4ECWOKz3
# +SmJw7wXsFSFQrP8DJ6LGYnn8AtqgcKBGUIZUnWKNsIdw2FzLixre24/LAl4FOmR
# sqlb30mjdAy87JGA0j3mSj5mO0+7hvoyGtmW9I/2kQH2zsZ0/fZMcm8Qq3UwxTSw
# ethQ/gpY3UA8x1RtnWN0SCyxTkctwRQEcb9k+SS+c23Kjgm9swFXSVRk2XPXfx5b
# RAGOWhmRaw2fpCjcZxkoJLo4S5pu+yFUa2pFEUep8beuyOiJXk+d0tBMdrVXVAmx
# aQFEfnyhYWxz/gq77EFmPWn9y8FBSX5+k77L+DvktxW/tM4+pTFRhLy/AsGConsX
# HRWJjXD+57XQKBqJC4822rpM+Zv/Cuk0+CQ1ZyvgDbjmjJnW4SLq8CdCPSWU5nR0
# W2rRnj7tfqAxM328y+l7vzhwRNGQ8cirOoo6CGJ/2XBjU02N7oJtpQUQwXEGahC0
# HVUzWLOhcGbyoYIDVjCCAj4CAQEwggEBoYHZpIHWMIHTMQswCQYDVQQGEwJVUzET
# MBEGA1UECBMKV2FzaGluZ3RvbjEQMA4GA1UEBxMHUmVkbW9uZDEeMBwGA1UEChMV
# TWljcm9zb2Z0IENvcnBvcmF0aW9uMS0wKwYDVQQLEyRNaWNyb3NvZnQgSXJlbGFu
# ZCBPcGVyYXRpb25zIExpbWl0ZWQxJzAlBgNVBAsTHm5TaGllbGQgVFNTIEVTTjo2
# RjFBLTA1RTAtRDk0NzElMCMGA1UEAxMcTWljcm9zb2Z0IFRpbWUtU3RhbXAgU2Vy
# dmljZaIjCgEBMAcGBSsOAwIaAxUAWxPKLDixcu4ygj3RSJig/nteDBSggYMwgYCk
# fjB8MQswCQYDVQQGEwJVUzETMBEGA1UECBMKV2FzaGluZ3RvbjEQMA4GA1UEBxMH
# UmVkbW9uZDEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMSYwJAYDVQQD
# Ex1NaWNyb3NvZnQgVGltZS1TdGFtcCBQQ0EgMjAxMDANBgkqhkiG9w0BAQsFAAIF
# AO7ChC8wIhgPMjAyNjEyMDgxMzI3MTFaGA8yMDI2MTIwOTEzMjcxMVowdDA6Bgor
# BgEEAYRZCgQBMSwwKjAKAgUA7sKELwIBADAHAgEAAgIUTzAHAgEAAgIYZTAKAgUA
# 7sPVrwIBADA2BgorBgEEAYRZCgQCMSgwJjAMBgorBgEEAYRZCgMCoAowCAIBAAID
# B6EgoQowCAIBAAIDAYagMA0GCSqGSIb3DQEBCwUAA4IBAQAn1fcHXBRQwmRHneaN
# 3tw0WD5vtelxvFBvDhyTfapCiOsUxi9F+R23/JLjxX5wrcV+QsbZ13SIvN0LQ05w
# C0srvVRU8B3Ipizl4yxDYBEEMTFVchOpgOyZE3zSy3al6U++2M9+FaJd7lTjEgm5
# fVEDF32F2KoGCQUkDIMtIzCVlg2rATjw1Lu976qRlD6lKCa4tzE0q6ZdruWkcXxF
# 8kooz6l2TVzMC9RpFKmbzqrRzwd3xAx53Dqa0lgRSbuTxfJZAhr8G01RyuNowgBB
# W3SKx/Bp2ac/7yNy7xSIkvuUzv2v8giyMnCNOYCvqZYsLZr7zx/lndHjYJUBDo79
# vpqBMYIEDTCCBAkCAQEwgZMwfDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCldhc2hp
# bmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jw
# b3JhdGlvbjEmMCQGA1UEAxMdTWljcm9zb2Z0IFRpbWUtU3RhbXAgUENBIDIwMTAC
# EzMAAAIzEF+3NtqoQFIAAQAAAjMwDQYJYIZIAWUDBAIBBQCgggFKMBoGCSqGSIb3
# DQEJAzENBgsqhkiG9w0BCRABBDAvBgkqhkiG9w0BCQQxIgQgyg3hNKxTKIZpZUcp
# tuT1WkJ4NYw3XJ+S4SC+PC+LJ84wgfoGCyqGSIb3DQEJEAIvMYHqMIHnMIHkMIG9
# BCCWue5iC0tIXWaU0QT/Up3MULZUb5U9e96q40RB0g45lzCBmDCBgKR+MHwxCzAJ
# BgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAwDgYDVQQHEwdSZWRtb25k
# MR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xJjAkBgNVBAMTHU1pY3Jv
# c29mdCBUaW1lLVN0YW1wIFBDQSAyMDEwAhMzAAACMxBftzbaqEBSAAEAAAIzMCIE
# IAynlJoD1yBFs2Duzsk3xZRRri3TkBgCUpDVfJ9XA0VjMA0GCSqGSIb3DQEBCwUA
# BIICABEy34t9nXIQvRR7b62KgF8UpN8wQrTjbAk0i7m5GScH8keLHgRiJrW3drlh
# oePlUF7XtlxdoPCXEI4CyCWoIAPbEvbRxLpMH/0tP7O2ycFqIlL5nchOYlJw2XBX
# H9MAfXjU1xEiVrsT+0k6VY2y4IOBFn4kXk9Nl7zlZG5K5Mk+CBnVhu1ThIV9KrFk
# vb0sAVrs7QbV3K5fSpyxBoN18E4Kbzz/Tr6Grf7c4vwYy8gkfo0lU4R6hA9doGME
# eOiXed1eHQ3ZzaONkxNFt3EbKZ2GWaC3LDXzPfVuAA/VkEcOkvK/SpgfpDzPyZLA
# eGHLogtI7ddoj3NmbITVqxG2ztG6xaFyzJLlZuGXH/xcqbomaU9s0Sz4MuK9LrFG
# tbePEsEaOClH5tVNYOdsT+e8iYF8oZKMXIbOHNjnrvhCUsOV4uxc7QUcPs2yhu/b
# f5yz9ijqQ2y8vcnnebmPJPmc4FxaVuflQrHD2OEIW9ZKlQTZDdU8RoyRFy9U54av
# 7hAa2SKjd6uVa+ki+KGhPAJdjOTLsT6DYqTk4VIJ/Wx+jeOazZlhraxF8qMizuWw
# RMJ6nhHnfKC2krHwYMCYMaHSPldaBBU3ZYHoEwls6Ruu8xp+77hpFixFERbCiiYl
# 4ze0UkS56wInr1sWwq0sR8NSZpRQz0ZPm16dN/dQgj7seaF4
# SIG # End signature block
