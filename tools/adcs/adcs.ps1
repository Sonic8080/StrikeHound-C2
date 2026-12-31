[CmdletBinding()]
param(
    [string]$Server,
    [string]$Domain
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

function Get-Ekus {
    param($Result)
    $set = @()
    foreach ($attr in @('pkiextendedkeyusage', 'msPKI-Certificate-Application-Policy')) {
        foreach ($v in @($Result.Properties[$attr])) {
            if ($v) { $set += [string]$v }
        }
    }
    return @($set | Select-Object -Unique)
}

function Test-LowPrivWrite {
    param($Bytes)
    if ($null -eq $Bytes) { return $false }
    try {
        $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
        $sd.SetSecurityDescriptorBinaryForm([byte[]]$Bytes)
        $aces = $sd.Access
    } catch {
        return $false
    }
    foreach ($ace in $aces) {
        if ([string]$ace.AccessControlType -ne 'Allow') { continue }
        $id = [string]$ace.IdentityReference
        $low = $false
        foreach ($n in @('NT AUTHORITY\Authenticated Users', 'Everyone', 'BUILTIN\Users',
                         'NT AUTHORITY\NETWORK', 'S-1-5-11', 'S-1-1-0')) {
            if ($id -eq $n) { $low = $true; break }
        }
        if (-not $low -and $id -match 'Domain Users') { $low = $true }
        if (-not $low) { continue }
        $rights = [string]$ace.ActiveDirectoryRights
        if ($rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty') {
            return $true
        }
    }
    return $false
}

$dc = Get-DcName $Server
if (-not $Domain) {
    try { $Domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name } catch { }
}
$rootDse = [ADSI]"LDAP://$dc/RootDSE"
$config = [string]$rootDse.configurationNamingContext
if (-not $config) { throw "cannot read configurationNamingContext from $dc" }

Write-Output "domain: $Domain"
Write-Output "dc: $dc"
Write-Output ''

$pki = "CN=Public Key Services,CN=Services,$config"

$published = New-Object System.Collections.Generic.HashSet[string]
$caRows = New-Object System.Collections.Generic.List[object]
try {
    $caBase = [ADSI]"LDAP://$dc/CN=Enrollment Services,$pki"
    $caSearch = New-Object System.DirectoryServices.DirectorySearcher($caBase)
    $caSearch.Filter = '(objectClass=pKIEnrollmentService)'
    $caSearch.SearchScope = 'OneLevel'
    foreach ($p in @('name', 'dNSHostName', 'certificateTemplates')) {
        [void]$caSearch.PropertiesToLoad.Add($p)
    }
    foreach ($ca in $caSearch.FindAll()) {
        $templates = @($ca.Properties['certificatetemplates'])
        foreach ($t in $templates) { [void]$published.Add([string]$t) }
        $caRows.Add([pscustomobject]@{
            CA = [string](Get-First $ca 'name')
            Host = [string](Get-First $ca 'dNSHostName')
            Templates = $templates.Count
        })
    }
} catch {
    Write-Output "ca_enumeration_error: $($_.Exception.Message)"
}

Write-Output 'certificate authorities:'
if ($caRows.Count -eq 0) {
    Write-Output '  none'
} else {
    $caRows | Format-Table -AutoSize | Out-String -Width 200 | Write-Output
}
Write-Output ''

$rows = New-Object System.Collections.Generic.List[object]
try {
    $tplBase = [ADSI]"LDAP://$dc/CN=Certificate Templates,$pki"
    $tplSearch = New-Object System.DirectoryServices.DirectorySearcher($tplBase)
    $tplSearch.Filter = '(objectClass=pKICertificateTemplate)'
    $tplSearch.SearchScope = 'OneLevel'
    $tplSearch.PageSize = 500
    foreach ($p in @('name', 'displayName', 'msPKI-Certificate-Name-Flag',
                     'msPKI-Enrollment-Flag', 'pKIExtendedKeyUsage',
                     'msPKI-Certificate-Application-Policy',
                     'msPKI-Template-Schema-Version', 'nTSecurityDescriptor')) {
        [void]$tplSearch.PropertiesToLoad.Add($p)
    }

    foreach ($t in $tplSearch.FindAll()) {
        $cn = [string](Get-First $t 'name')
        $label = [string](Get-First $t 'displayName')
        if (-not $label) { $label = $cn }

        $nameFlag = 0
        $v = Get-First $t 'msPKI-Certificate-Name-Flag'
        if ($null -ne $v) { $nameFlag = [int]$v }
        $enrollFlag = 0
        $v = Get-First $t 'msPKI-Enrollment-Flag'
        if ($null -ne $v) { $enrollFlag = [int]$v }

        $ekus = Get-Ekus $t
        $anyPurpose = ($ekus -contains '2.5.29.37.0') -or ($ekus.Count -eq 0)
        $clientAuth = $anyPurpose -or ($ekus -contains '1.3.6.1.5.5.7.3.2') -or
                      ($ekus -contains '1.3.6.1.5.2.3.4') -or ($ekus -contains '1.3.6.1.5.2.3.5')
        $requestAgent = $ekus -contains '1.3.6.1.4.1.311.20.2.1'
        $suppliesSubject = (($nameFlag -band 1) -ne 0)
        $managerApproval = (($enrollFlag -band 2) -ne 0)
        $lowPriv = Test-LowPrivWrite (Get-First $t 'nTSecurityDescriptor')
        $isPublished = $published.Contains($cn)

        $risk = @()
        if ($isPublished -and $suppliesSubject -and $clientAuth -and -not $managerApproval) { $risk += 'ESC1' }
        if ($isPublished -and $anyPurpose -and -not $managerApproval) { $risk += 'ESC2' }
        if ($isPublished -and $requestAgent -and -not $managerApproval) { $risk += 'ESC3' }
        if ($lowPriv) { $risk += 'ESC4' }

        $rows.Add([pscustomobject]@{
            Template         = $label
            Published        = $isPublished
            ClientAuth       = $clientAuth
            SuppliesSubject  = $suppliesSubject
            ManagerApproval  = $managerApproval
            AnyPurpose       = $anyPurpose
            RequestAgent     = $requestAgent
            LowPrivWrite     = $lowPriv
            Risk             = ($risk -join ',')
        })
    }
} catch {
    Write-Output "template_enumeration_error: $($_.Exception.Message)"
}

Write-Output 'certificate templates:'
if ($rows.Count -eq 0) {
    Write-Output '  none'
} else {
    $rows | Sort-Object Template | Format-Table -AutoSize | Out-String -Width 240 | Write-Output
}
$flagged = @($rows | Where-Object { $_.Risk })
Write-Output "templates=$($rows.Count) flagged=$($flagged.Count)"
