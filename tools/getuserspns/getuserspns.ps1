[CmdletBinding()]
param(
    [string]$Domain,
    [string]$Server,
    [string]$Output,
    [switch]$IncludeDisabled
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

function Convert-FileTimeValue {
    param($Value)
    try { return [DateTime]::FromFileTime([int64]$Value) } catch { return $null }
}

if (-not $Domain) {
    try { $Domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name } catch { }
}
if (-not $Output) { $Output = Join-Path $env:TEMP 'spnscan.csv' }

$dc = Get-DcName $Server
Write-Output "domain: $Domain"
Write-Output "dc: $dc"

$searcher = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$dc")
$searcher.Filter = '(&(objectCategory=user)(servicePrincipalName=*))'
$searcher.PageSize = 1000
$searcher.SearchScope = 'Subtree'
foreach ($p in @('servicePrincipalName', 'samAccountName', 'distinguishedName',
                 'pwdLastSet', 'userAccountControl', 'memberOf', 'adminCount')) {
    [void]$searcher.PropertiesToLoad.Add($p)
}

$rows = New-Object System.Collections.Generic.List[object]
foreach ($r in $searcher.FindAll()) {
    $uac = 0
    if ($r.Properties['useraccountcontrol'].Count -gt 0) {
        $uac = [int]$r.Properties['useraccountcontrol'][0]
    }
    $disabled = (($uac -band 2) -ne 0)
    if ($disabled -and -not $IncludeDisabled) { continue }

    $account = [string]$r.Properties['samaccountname'][0]
    $dn = [string]$r.Properties['distinguishedname'][0]
    $adminCount = 0
    if ($r.Properties['admincount'].Count -gt 0) { $adminCount = [int]$r.Properties['admincount'][0] }

    $pwd = $null
    if ($r.Properties['pwdlastset'].Count -gt 0) {
        $pwd = Convert-FileTimeValue $r.Properties['pwdlastset'][0]
    }

    foreach ($spn in @($r.Properties['serviceprincipalname'])) {
        if (-not $spn) { continue }
        $rows.Add([pscustomobject]@{
            Account        = $account
            SPN            = [string]$spn
            PasswordLastSet = if ($pwd) { $pwd.ToString('yyyy-MM-dd HH:mm') } else { '' }
            Disabled       = $disabled
            AdminCount     = $adminCount
            DN             = $dn
        })
    }
}

$sorted = $rows | Sort-Object Account, SPN
$sorted | Format-Table -AutoSize | Out-String -Width 260 | Write-Output
Write-Output "kerberoastable_accounts=$(@($sorted | Select-Object -ExpandProperty Account -Unique).Count) spns=$($sorted.Count)"

$sorted | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $Output
Write-Output "csv=$Output"
