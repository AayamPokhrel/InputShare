#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$Classes = @(
    'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E96B-E325-11CE-BFC1-08002BE10318}',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E96F-E325-11CE-BFC1-08002BE10318}'
)

foreach ($Path in $Classes) {
    $Current = (Get-ItemProperty -Path $Path -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters
    if ($Current) {
        $Updated = @($Current | Where-Object { $_ -and $_ -ne 'inputshare_filter' })
        if ($Updated.Count -gt 0) {
            Set-ItemProperty -Path $Path -Name UpperFilters -Value ([string[]]$Updated) -Type MultiString
        } else {
            Remove-ItemProperty -Path $Path -Name UpperFilters -ErrorAction SilentlyContinue
        }
    }
}

$Inf = Join-Path $PSScriptRoot 'inputshare_filter.inf'
if (Test-Path $Inf) {
    $Section = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'DefaultUninstall.NTarm64' } else { 'DefaultUninstall.NTamd64' }
    & rundll32.exe setupapi.dll,InstallHinfSection $Section 132 $Inf
}
& sc.exe delete inputshare_filter 2>$null | Out-Null

$Drivers = & pnputil.exe /enum-drivers 2>&1 | Out-String
$CurrentPub = $null
foreach ($Line in ($Drivers -split "`r?`n")) {
    if ($Line -match 'Published Name\s*:\s*(\S+\.inf)') {
        $CurrentPub = $Matches[1]
    } elseif ($Line -match 'Original Name\s*:\s*inputshare_filter\.inf' -and $CurrentPub) {
        & pnputil.exe /delete-driver $CurrentPub /uninstall /force 2>&1 | Out-Null
        $CurrentPub = $null
    }
}

Write-Output 'Removed inputshare_filter registration. Reboot Windows to finish unloading the class filter.'
