#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only audit of AI applications holding OAuth consent in a Microsoft Entra ID tenant.

.DESCRIPTION
    Answers one question: which AI apps can currently reach our company data, who
    let them in, and what can they read?

    READ-ONLY. Requests only *.Read.All scopes and never writes, revokes, or
    modifies anything. That is deliberate -- an audit you can run against
    production on a Tuesday afternoon without a change ticket is an audit that
    actually gets run. Everything this finds must be remediated by a human in the
    portal.

    Two modes:
      (default)  Match tenant apps against ai-app-signatures.json and report hits.
      -Discover  Ignore signatures and dump EVERY third-party app holding risky
                 scopes. Use this to find AI tools the signature file doesn't
                 know about yet, and to harvest confirmed appIds.

.PARAMETER SignaturePath
    Path to ai-app-signatures.json. Defaults to the script's own directory.

.PARAMETER OutputPath
    Directory for CSV output. Defaults to the current directory.

.PARAMETER Discover
    Report all third-party apps with risky scopes, not just signature matches.

.PARAMETER IncludeMicrosoftApps
    Include Microsoft first-party apps, which are excluded by default.
    Turn this on if you specifically want to review M365 Copilot's footprint.

.PARAMETER TenantId
    Optional tenant ID or domain, for accounts with access to several tenants.

.EXAMPLE
    .\Invoke-ShadowAIAudit.ps1
    Standard audit against signatures.

.EXAMPLE
    .\Invoke-ShadowAIAudit.ps1 -Discover -OutputPath C:\audit
    Full sweep of third-party apps with risky scopes.

.NOTES
    Requires the Microsoft.Graph PowerShell SDK:
        Install-Module Microsoft.Graph -Scope CurrentUser

    Consent needed (all read-only):
        Application.Read.All   enterprise apps / service principals
        Directory.Read.All     OAuth2 permission grants
        Policy.Read.All        tenant user-consent policy
        User.ReadBasic.All     resolve consenting users to UPNs

    Project: https://cyberict.com
#>

[CmdletBinding()]
param(
    [string] $SignaturePath,
    [string] $OutputPath = (Get-Location).Path,
    [switch] $Discover,
    [switch] $IncludeMicrosoftApps,
    [string] $TenantId
)

$ErrorActionPreference = 'Stop'

# Microsoft's own publisher tenant. First-party apps (Teams, Outlook, M365
# Copilot) carry this as AppOwnerOrganizationId. They are excluded by default --
# not because they're risk-free, but because they're governed through licensing
# and tenant policy rather than OAuth consent, and leaving them in buries the
# third-party findings that actually need action.
$MicrosoftTenantId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'

$RequiredScopes = @(
    'Application.Read.All'
    'Directory.Read.All'
    'Policy.Read.All'
    'User.ReadBasic.All'
)

# ---------------------------------------------------------------- helpers ----

function Write-Section {
    param([string] $Text)
    Write-Host ''
    Write-Host ("=" * 74) -ForegroundColor DarkCyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ("=" * 74) -ForegroundColor DarkCyan
}

function Write-Field {
    param([string] $Label, [string] $Value, [ConsoleColor] $Color = 'Gray')
    Write-Host ("  {0,-22}" -f "$Label :") -NoNewline -ForegroundColor DarkGray
    Write-Host $Value -ForegroundColor $Color
}

function Get-RiskColor {
    param([string] $Risk)
    switch ($Risk) {
        'CRITICAL' { 'Red' }
        'HIGH'     { 'Yellow' }
        default    { 'Gray' }
    }
}

# ------------------------------------------------------------ signatures ----

if (-not $SignaturePath) {
    $SignaturePath = Join-Path $PSScriptRoot 'ai-app-signatures.json'
}
if (-not (Test-Path $SignaturePath)) {
    throw "Signature file not found at '$SignaturePath'. Pass -SignaturePath, or use -Discover to run without signatures."
}

$sig = Get-Content $SignaturePath -Raw | ConvertFrom-Json

$criticalScopes = @($sig.riskyScopes.critical.scopes)
$highScopes     = @($sig.riskyScopes.high.scopes)
$persistScopes  = @($sig.riskyScopes.persistence.scopes)
$allRiskyScopes = $criticalScopes + $highScopes

function Get-ScopeRisk {
    <# Highest severity present in a space-delimited scope string. #>
    param([string] $ScopeString)
    if ([string]::IsNullOrWhiteSpace($ScopeString)) { return 'NONE' }
    $scopes = $ScopeString -split '\s+' | Where-Object { $_ }
    if ($scopes | Where-Object { $criticalScopes -contains $_ }) { return 'CRITICAL' }
    if ($scopes | Where-Object { $highScopes     -contains $_ }) { return 'HIGH' }
    return 'LOW'
}

function Get-MatchedRiskyScopes {
    param([string] $ScopeString)
    if ([string]::IsNullOrWhiteSpace($ScopeString)) { return @() }
    $scopes = $ScopeString -split '\s+' | Where-Object { $_ }
    @($scopes | Where-Object { $allRiskyScopes -contains $_ })
}

function Test-HasPersistence {
    param([string] $ScopeString)
    if ([string]::IsNullOrWhiteSpace($ScopeString)) { return $false }
    $scopes = $ScopeString -split '\s+' | Where-Object { $_ }
    [bool]($scopes | Where-Object { $persistScopes -contains $_ })
}

function Resolve-AiApp {
    <#
      Match a service principal against the signature file.
      appId is authoritative; domain and name matching are heuristics.
    #>
    param($ServicePrincipal)

    $spAppId = "$($ServicePrincipal.AppId)".ToLower()
    $spName  = "$($ServicePrincipal.DisplayName)".ToLower()
    $urls    = @(
        $ServicePrincipal.Homepage
        $ServicePrincipal.ReplyUrls
        $ServicePrincipal.PublisherName
    ) -join ' '
    $urls = $urls.ToLower()

    foreach ($app in $sig.apps) {
        if ($app.appIds -and ($app.appIds | ForEach-Object { "$_".ToLower() }) -contains $spAppId) {
            return [pscustomobject]@{ App = $app; MatchedOn = 'appId'; Confidence = 'confirmed' }
        }
    }
    foreach ($app in $sig.apps) {
        foreach ($d in @($app.domains)) {
            if ($d -and $urls -like "*$($d.ToLower())*") {
                return [pscustomobject]@{ App = $app; MatchedOn = "domain:$d"; Confidence = 'likely' }
            }
        }
    }
    foreach ($app in $sig.apps) {
        foreach ($p in @($app.namePatterns)) {
            if ($p -and $spName -like "*$($p.ToLower())*") {
                return [pscustomobject]@{ App = $app; MatchedOn = "name:$p"; Confidence = 'possible' }
            }
        }
    }
    return $null
}

# --------------------------------------------------------------- connect ----

Write-Section 'CyberICT Shadow AI Audit  --  read-only'

foreach ($m in @('Microsoft.Graph.Authentication','Microsoft.Graph.Applications','Microsoft.Graph.Identity.SignIns')) {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        throw "Module '$m' not installed. Run: Install-Module Microsoft.Graph -Scope CurrentUser"
    }
}

Write-Host "`n  Connecting to Microsoft Graph (read-only scopes)..." -ForegroundColor DarkGray
$connectArgs = @{ Scopes = $RequiredScopes; NoWelcome = $true }
if ($TenantId) { $connectArgs.TenantId = $TenantId }
Connect-MgGraph @connectArgs

$ctx = Get-MgContext
Write-Field 'Tenant'  $ctx.TenantId
Write-Field 'Account' $ctx.Account
Write-Field 'Mode'    $(if ($Discover) { 'DISCOVER (all third-party apps with risky scopes)' } else { 'SIGNATURE MATCH' })

# Fail loudly if consent was only partially granted -- a silent partial grant
# produces an empty report that looks identical to a clean tenant.
$granted = @($ctx.Scopes)
$missing = @($RequiredScopes | Where-Object { $granted -notcontains $_ })
if ($missing.Count -gt 0) {
    Write-Host "`n  [!] Missing consent for: $($missing -join ', ')" -ForegroundColor Red
    Write-Host "      Results will be incomplete. Ask an admin to grant these read-only scopes." -ForegroundColor Red
}

# ------------------------------------------------------------ collection ----

Write-Host "`n  Enumerating service principals..." -ForegroundColor DarkGray
$allSps = Get-MgServicePrincipal -All -Property Id,AppId,DisplayName,AppOwnerOrganizationId,PublisherName,Homepage,ReplyUrls,ServicePrincipalType,SignInAudience,Tags

$sps = if ($IncludeMicrosoftApps) { $allSps }
       else { $allSps | Where-Object { $_.AppOwnerOrganizationId -ne $MicrosoftTenantId } }

Write-Field 'Service principals' "$($allSps.Count) total, $($sps.Count) in scope"

$spById = @{}
foreach ($sp in $allSps) { $spById[$sp.Id] = $sp }

Write-Host "  Reading delegated permission grants..." -ForegroundColor DarkGray
$grants = Get-MgOauth2PermissionGrant -All
Write-Field 'Delegated grants' "$($grants.Count)"

Write-Host "  Reading application (app-only) role assignments..." -ForegroundColor DarkGray
$appRoleRows = @()
foreach ($sp in $sps) {
    try {
        $assignments = Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All -ErrorAction Stop
    } catch { continue }

    foreach ($a in $assignments) {
        $resourceSp = $spById[$a.ResourceId]
        $roleName = '(unresolved)'
        if ($resourceSp) {
            $role = $resourceSp.AppRoles | Where-Object { $_.Id -eq $a.AppRoleId } | Select-Object -First 1
            if ($role) { $roleName = $role.Value }
        }
        $appRoleRows += [pscustomobject]@{
            ClientSpId   = $sp.Id
            ResourceName = if ($resourceSp) { $resourceSp.DisplayName } else { $a.ResourceDisplayName }
            RoleName     = $roleName
        }
    }
}
Write-Field 'App-only grants' "$($appRoleRows.Count)"

$userCache = @{}
function Resolve-UserUpn {
    param([string] $UserId)
    if (-not $UserId) { return '(tenant-wide)' }
    if ($userCache.ContainsKey($UserId)) { return $userCache[$UserId] }
    try {
        $u = Get-MgUser -UserId $UserId -Property UserPrincipalName -ErrorAction Stop
        $userCache[$UserId] = $u.UserPrincipalName
    } catch {
        $userCache[$UserId] = "(deleted or inaccessible: $UserId)"
    }
    $userCache[$UserId]
}

# -------------------------------------------------------------- analysis ----

$findings = @()

foreach ($sp in $sps) {
    $spGrants  = @($grants | Where-Object { $_.ClientId -eq $sp.Id })
    $spAppRole = @($appRoleRows | Where-Object { $_.ClientSpId -eq $sp.Id })

    if ($spGrants.Count -eq 0 -and $spAppRole.Count -eq 0) { continue }

    $match = Resolve-AiApp -ServicePrincipal $sp

    $delegatedScopes = ($spGrants | ForEach-Object { $_.Scope }) -join ' '
    $appRoleScopes   = ($spAppRole | ForEach-Object { $_.RoleName }) -join ' '
    $combined        = "$delegatedScopes $appRoleScopes".Trim()

    $risk        = Get-ScopeRisk -ScopeString $combined
    $riskyList   = Get-MatchedRiskyScopes -ScopeString $combined
    $persistence = Test-HasPersistence -ScopeString $delegatedScopes

    # In signature mode report only matches. In discover mode report anything
    # holding a scope we consider risky, matched or not.
    $report = if ($Discover) { $risk -in @('CRITICAL','HIGH') } else { [bool]$match }
    if (-not $report) { continue }

    $tenantWide = @($spGrants | Where-Object { $_.ConsentType -eq 'AllPrincipals' }).Count -gt 0
    $userConsents = @($spGrants | Where-Object { $_.ConsentType -eq 'Principal' -and $_.PrincipalId })

    $consentedBy = if ($tenantWide) { '(admin: all users)' }
                   elseif ($userConsents.Count -gt 0) {
                       (@($userConsents | ForEach-Object { Resolve-UserUpn $_.PrincipalId }) | Select-Object -Unique) -join '; '
                   } else { '(app-only / admin)' }

    $findings += [pscustomobject]@{
        AppName        = $sp.DisplayName
        AppId          = $sp.AppId
        Vendor         = if ($match) { $match.App.vendor }   else { $sp.PublisherName }
        Category       = if ($match) { $match.App.category } else { 'unclassified' }
        SignatureMatch = if ($match) { $match.App.name }     else { '(none - discovered)' }
        MatchedOn      = if ($match) { $match.MatchedOn }    else { 'risky-scope' }
        Confidence     = if ($match) { $match.Confidence }   else { 'n/a' }
        Risk           = $risk
        TenantWide     = $tenantWide
        Persistence    = $persistence
        ConsentedBy    = $consentedBy
        UserCount      = @($userConsents | Select-Object -ExpandProperty PrincipalId -Unique).Count
        RiskyScopes    = ($riskyList | Select-Object -Unique) -join ', '
        AllScopes      = $combined
        Notes          = if ($match) { $match.App.notes } else { '' }
    }
}

$order = @{ 'CRITICAL' = 0; 'HIGH' = 1; 'LOW' = 2; 'NONE' = 3 }
$findings = $findings | Sort-Object @{ E = { $order[$_.Risk] } }, @{ E = 'TenantWide'; Descending = $true }, AppName

# ---------------------------------------------------------------- output ----

Write-Section "FINDINGS  --  $($findings.Count) app(s)"

if ($findings.Count -eq 0) {
    Write-Host "`n  No AI apps with OAuth consent found." -ForegroundColor Green
    if (-not $Discover) {
        Write-Host "  Re-run with -Discover before concluding you're clean -- the signature" -ForegroundColor Yellow
        Write-Host "  file only knows the apps it has been taught." -ForegroundColor Yellow
    }
} else {
    foreach ($f in $findings) {
        $c = Get-RiskColor $f.Risk
        Write-Host ''
        Write-Host "  [$($f.Risk)] $($f.AppName)" -ForegroundColor $c
        Write-Field 'App ID'      $f.AppId
        Write-Field 'Identified'  "$($f.SignatureMatch)  (via $($f.MatchedOn), $($f.Confidence))"
        if ($f.TenantWide) {
            Write-Field 'Consent' 'TENANT-WIDE - applies to every user' Red
        } else {
            Write-Field 'Consent' "$($f.UserCount) user(s): $($f.ConsentedBy)" Yellow
        }
        if ($f.Persistence) {
            Write-Field 'Persistence' 'offline_access - retains a refresh token' Red
        }
        if ($f.RiskyScopes) { Write-Field 'Risky scopes' $f.RiskyScopes $c }
        if ($f.Notes)       { Write-Field 'Note' $f.Notes DarkGray }
    }
}

# --- tenant consent policy: the control that determines whether this recurs ---

Write-Section 'TENANT CONSENT POLICY'

try {
    $policy = Get-MgPolicyAuthorizationPolicy -ErrorAction Stop
    $grantPolicies = @($policy.DefaultUserRolePermissions.PermissionGrantPoliciesAssigned)

    if ($grantPolicies.Count -eq 0) {
        Write-Host "`n  [OK] Users cannot consent to applications." -ForegroundColor Green
        Write-Host "       Every AI app above required an administrator." -ForegroundColor DarkGray
    }
    elseif ($grantPolicies -match 'ManagePermissionGrantsForSelf.microsoft-user-default-low') {
        Write-Host "`n  [PARTIAL] Users may consent, limited to low-impact scopes." -ForegroundColor Yellow
        Write-Host "            Reasonable middle ground. Confirm the classification matches" -ForegroundColor DarkGray
        Write-Host "            your view of 'low impact'." -ForegroundColor DarkGray
    }
    else {
        Write-Host "`n  [!] Users can consent to applications." -ForegroundColor Red
        Write-Host "      Any employee can grant a new AI app access to their mail and files" -ForegroundColor DarkGray
        Write-Host "      without involving IT. Findings above are a snapshot, not a ceiling." -ForegroundColor DarkGray
        Write-Host "      Policies: $($grantPolicies -join ', ')" -ForegroundColor DarkGray
    }

    $arc = $policy.AllowUserConsentForRiskyApps
    if ($null -ne $arc) {
        Write-Field 'Risky-app consent' $(if ($arc) { 'ALLOWED' } else { 'blocked' }) $(if ($arc) { 'Red' } else { 'Green' })
    }
} catch {
    Write-Host "`n  Could not read consent policy: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------ CSVs ----

if ($findings.Count -gt 0) {
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $csv = Join-Path $OutputPath "shadow-ai-audit-$stamp.csv"
    $findings | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    Write-Section 'OUTPUT'
    Write-Field 'CSV' $csv Green
}

# ------------------------------------------------------- what this misses ----

Write-Section 'WHAT THIS AUDIT DOES NOT CATCH'

@(
    'Personal accounts. Someone pasting a customer list into chatgpt.com while'
    'signed into personal Gmail leaves no trace in your tenant. This is probably'
    'the most common form of shadow AI and it is invisible here.'
    ''
    'Desktop and CLI clients. ChatGPT Desktop, Claude Desktop, Ollama and similar'
    'do not require an Entra OAuth grant. Only endpoint tooling sees those.'
    ''
    'IDE assistants and MCP servers. Copilot, Cursor, Cline and locally-configured'
    'MCP servers run with the developer''s own permissions and never appear as an'
    'enterprise app. Independent audits have found a large share of MCP servers'
    'ship with no authentication at all.'
    ''
    'AI embedded in software you already approved. If a sanctioned SaaS app added'
    'AI features after you consented, the grant predates the risk and looks normal.'
    ''
    'Prompt content. This shows which apps CAN read your data. It cannot show what'
    'anyone actually sent.'
    ''
    'Browser extensions. Extension-based AI tools operate in the browser session'
    'and require no tenant consent.'
) | ForEach-Object {
    if ($_ -eq '') { Write-Host '' } else { Write-Host "  $_" -ForegroundColor DarkGray }
}

Write-Host ''
Write-Host "  A clean result here means your Entra consent surface is clean." -ForegroundColor Yellow
Write-Host "  It does not mean your organisation isn't using shadow AI." -ForegroundColor Yellow
Write-Host ''

if (-not $Discover) {
    Write-Host "  Next: re-run with -Discover to surface AI apps the signature file" -ForegroundColor Cyan
    Write-Host "  doesn't know yet, and to collect confirmed appIds worth contributing." -ForegroundColor Cyan
    Write-Host ''
}
