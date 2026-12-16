#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$Here = $PSScriptRoot
$Sys = Join-Path $Here 'inputshare_filter.sys'
$Inf = Join-Path $Here 'inputshare_filter.inf'
$Cer = Join-Path $Here 'InputShareTest.cer'

if (-not (Test-Path $Sys) -or -not (Test-Path $Inf)) {
    throw 'Missing driver files (inputshare_filter.sys / inputshare_filter.inf)'
}

if (Test-Path $Cer) {
    Import-Certificate -FilePath $Cer -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    Import-Certificate -FilePath $Cer -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
}

$SysDir = if (-not [Environment]::Is64BitProcess -and (Test-Path "$env:SystemRoot\Sysnative\pnputil.exe")) {
    "$env:SystemRoot\Sysnative"
} else {
    "$env:SystemRoot\System32"
}
$PnPUtil = Join-Path $SysDir 'pnputil.exe'
$Rundll32 = Join-Path $SysDir 'rundll32.exe'
$BcdEdit = Join-Path $SysDir 'bcdedit.exe'
$IsArm64 = $env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64'

& $PnPUtil /add-driver $Inf /install
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010 -and $LASTEXITCODE -ne 259) {
    throw "pnputil failed with exit code $LASTEXITCODE"
}
if (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\inputshare_filter')) {
    $Section = if ($IsArm64) { 'DefaultInstall.NTarm64' } else { 'DefaultInstall.NTamd64' }
    $StagedInf = Get-ChildItem (Join-Path $SysDir 'DriverStore\FileRepository\inputshare_filter.inf_*') -Filter 'inputshare_filter.inf' -Recurse -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    $TargetInf = if ($StagedInf) { $StagedInf } else { $Inf }
    & $Rundll32 setupapi.dll,InstallHinfSection $Section 132 $TargetInf | Out-Null
}
if (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\inputshare_filter')) {
    throw 'inputshare_filter service registration did not complete'
}

$Classes = @(
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E96B-E325-11CE-BFC1-08002BE10318}'; Base = 'kbdclass' },
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E96F-E325-11CE-BFC1-08002BE10318}'; Base = 'mouclass' }
)

foreach ($Entry in $Classes) {
    $Current = (Get-ItemProperty -Path $Entry.Path -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters
    $Updated = [System.Collections.Generic.List[string]]::new()
    $Inserted = $false
    foreach ($Item in @($Current)) {
        if (-not $Item -or $Item -eq 'inputshare_filter') {
            continue
        }
        $Clean = if ($Item -eq ('inputshare_filter' + $Entry.Base)) { $Entry.Base } else { $Item }
        if ($Clean -eq $Entry.Base -and -not $Inserted) {
            $Updated.Add('inputshare_filter')
            $Inserted = $true
        }
        if (-not $Updated.Contains($Clean)) {
            $Updated.Add($Clean)
        }
    }
    if (-not $Updated.Contains($Entry.Base)) {
        if (-not $Inserted) {
            $Updated.Add('inputshare_filter')
            $Inserted = $true
        }
        $Updated.Add($Entry.Base)
    }
    if (-not $Inserted) {
        $Updated.Insert(0, 'inputshare_filter')
    }
    Set-ItemProperty -Path $Entry.Path -Name UpperFilters -Value ([string[]]$Updated.ToArray()) -Type MultiString
    $Verify = @((Get-ItemProperty -Path $Entry.Path -Name UpperFilters -ErrorAction Stop).UpperFilters)
    if ($Verify.Count -lt 2 -or -not ($Verify -contains 'inputshare_filter') -or -not ($Verify -contains $Entry.Base)) {
        throw "Failed to write UpperFilters for $($Entry.Path)"
    }
}

Write-Output 'Installed inputshare_filter.'
if (Test-Path $Cer) {
    $Bcd = & $BcdEdit /enum '{current}' 2>$null | Out-String
    if ($Bcd -match 'testsigning\s+(Yes|On|1)') {
        Write-Output 'Test Signing is enabled. Reboot Windows to attach inputshare_filter to keyboard and mouse stacks.'
    } else {
        Write-Output "This driver is test-signed. Enable Test Signing as Administrator ('bcdedit /set testsigning on', with Secure Boot disabled) and reboot Windows to load inputshare_filter.sys."
    }
} else {
    Write-Output 'Reboot Windows to attach inputshare_filter to keyboard and mouse stacks.'
}
