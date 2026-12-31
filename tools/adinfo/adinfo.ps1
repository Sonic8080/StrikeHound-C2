[CmdletBinding()]
param(
    [string]$Domain,
    [string]$Server
)

$ErrorActionPreference = 'Stop'

function Get-DcName {
    param([string]$Name)
    if ($Name) { return $Name }
    try {
        $d = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $dc = $d.DomainControllers | Select-Object -First 1
        if ($dc) { return $dc.Name }
        return $d.Name
    } catch {
        throw 'cannot discover a domain controller; pass -Server'
    }
}

function Get-First {
    param($Result, [string]$Name)
    if ($null -eq $Result) { return $null }
    if ($Result.Properties[$Name].Count -gt 0) { return $Result.Properties[$Name][0] }
    return $null
}

function Format-Interval {
    param($Value)
    if ($null -eq $Value) { return 'n/a' }
    try {
        $ticks = [int64]$Value
        if ($ticks -eq 0) { return 'never' }
        $ts = [TimeSpan]::FromTicks([math]::Abs($ticks))
        if ($ts.TotalDays -ge 1) { return ('{0:0.#} days' -f $ts.TotalDays) }
        if ($ts.TotalHours -ge 1) { return ('{0:0.#} hours' -f $ts.TotalHours) }
        return ('{0:0} minutes' -f $ts.TotalMinutes)
    } catch { return [string]$Value }
}

if (-not $Domain) {
    try { $Domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name } catch { }
}
$dc = Get-DcName $Server
$rootDse = [ADSI]"LDAP://$dc/RootDSE"
$dn = [string]$rootDse.defaultNamingContext
$config = [string]$rootDse.configurationNamingContext

$base = [ADSI]"LDAP://$dc/$dn"
$searcher = New-Object System.DirectoryServices.DirectorySearcher($base)
$searcher.Filter = '(objectClass=domainDNS)'
$searcher.SearchScope = 'Base'
foreach ($p in @('msDS-Behavior-Version', 'minPwdLength', 'pwdHistoryLength', 'pwdProperties',
                 'lockoutThreshold', 'lockoutDuration', 'lockoutObservationWindow',
                 'maxPwdAge', 'minPwdAge', 'ms-DS-MachineAccountQuota',
                 'distinguishedName', 'name')) {
    [void]$searcher.PropertiesToLoad.Add($p)
}
$dom = $searcher.FindOne()
if (-not $dom) { throw "cannot read domain object at $dn" }

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("domain: $Domain")
$lines.Add("dn: $dn")
$lines.Add("dc: $dc")
$lines.Add("functional_level: $(Get-First $dom 'msDS-Behavior-Version')")
$lines.Add("machine_account_quota: $(Get-First $dom 'ms-DS-MachineAccountQuota')")
$lines.Add('')
$lines.Add('password policy:')
$lines.Add("  min_length: $(Get-First $dom 'minPwdLength')")
$lines.Add("  history: $(Get-First $dom 'pwdHistoryLength')")
$props = Get-First $dom 'pwdProperties'
$complex = 'no'
if ($null -ne $props -and (([int]$props -band 1) -ne 0)) { $complex = 'yes' }
$lines.Add("  complexity: $complex (pwdProperties=0x$('{0:X}' -f [int]$props))")
$lines.Add("  lockout_threshold: $(Get-First $dom 'lockoutThreshold')")
$lines.Add("  lockout_duration: $(Format-Interval (Get-First $dom 'lockoutDuration'))")
$lines.Add("  max_age: $(Format-Interval (Get-First $dom 'maxPwdAge'))")
$lines.Add("  min_age: $(Format-Interval (Get-First $dom 'minPwdAge'))")
$lines.Add('')

$lines.Add('trusts:')
$trustSearcher = New-Object System.DirectoryServices.DirectorySearcher($base)
$trustSearcher.Filter = '(objectClass=trustedDomain)'
$trustSearcher.PageSize = 100
foreach ($p in @('trustDirection', 'trustType', 'trustAttributes', 'flatName', 'name')) {
    [void]$trustSearcher.PropertiesToLoad.Add($p)
}
$trusts = @($trustSearcher.FindAll())
if ($trusts.Count -eq 0) {
    $lines.Add('  none')
} else {
    foreach ($t in $trusts) {
        $dir = [int](Get-First $t 'trustDirection')
        $dirText = switch ($dir) { 1 { 'inbound' } 2 { 'outbound' } 3 { 'bidirectional' } default { "unknown($dir)" } }
        $lines.Add("  $([string](Get-First $t 'flatName')) type=$([string](Get-First $t 'trustType')) direction=$dirText attrs=$([string](Get-First $t 'trustAttributes'))")
    }
}
$lines.Add('')

$lines.Add('privileged groups:')
$groupSearcher = New-Object System.DirectoryServices.DirectorySearcher($base)
$groupSearcher.Filter = '(&(objectClass=group)(|(cn=Domain Admins)(cn=Enterprise Admins)(cn=Administrators)(cn=Account Operators)(cn=Backup Operators)(cn=DnsAdmins)(cn=Server Operators)(cn=Print Operators)))'
$groupSearcher.PageSize = 100
foreach ($p in @('samAccountName', 'member', 'distinguishedName')) {
    [void]$groupSearcher.PropertiesToLoad.Add($p)
}
foreach ($g in $groupSearcher.FindAll()) {
    $name = [string](Get-First $g 'samAccountName')
    $members = @($g.Properties['member'])
    $lines.Add("  $name ($($members.Count))")
    $shown = 0
    foreach ($m in $members) {
        if ($shown -ge 12) {
            $lines.Add("    ... $($members.Count - 12) more")
            break
        }
        $lines.Add("    $([string]$m)")
        $shown++
    }
}

$lines | ForEach-Object { Write-Output $_ }
