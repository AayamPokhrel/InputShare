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

& pnputil.exe /add-driver $Inf /install
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) {
    throw "pnputil failed with exit code $LASTEXITCODE"
}
if (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\inputshare_filter')) {
    $Section = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'DefaultInstall.NTarm64' } else { 'DefaultInstall.NTamd64' }
    & rundll32.exe setupapi.dll,InstallHinfSection $Section 132 $Inf
}

$Classes = @(
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E96B-E325-11CE-BFC1-08002BE10318}'; Base = 'kbdclass' },
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E96F-E325-11CE-BFC1-08002BE10318}'; Base = 'mouclass' }
)

foreach ($Entry in $Classes) {
    $Current = (Get-ItemProperty -Path $Entry.Path -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters
    $List = @()
    if ($Current) {
        $List = @($Current | Where-Object { $_ -and $_ -ne 'inputshare_filter' })
    }
    $Idx = [Array]::IndexOf($List, $Entry.Base)
    if ($Idx -ge 0) {
        $Before = if ($Idx -gt 0) { $List[0..($Idx - 1)] } else { @() }
        $After = $List[$Idx..($List.Count - 1)]
        $Updated = @($Before + 'inputshare_filter' + $After)
    } else {
        $Updated = @('inputshare_filter') + $List
    }
    Set-ItemProperty -Path $Entry.Path -Name UpperFilters -Value ([string[]]$Updated) -Type MultiString
}

Write-Output 'Installed inputshare_filter. Reboot Windows (with Test Signing enabled if using the test cert) to attach to keyboard and mouse stacks.'
