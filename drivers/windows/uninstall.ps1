#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$Classes = @(
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E96B-E325-11CE-BFC1-08002BE10318}'; Base = 'kbdclass' },
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E96F-E325-11CE-BFC1-08002BE10318}'; Base = 'mouclass' }
)

foreach ($Entry in $Classes) {
    $Current = (Get-ItemProperty -Path $Entry.Path -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters
    if ($Current) {
        $Updated = [System.Collections.Generic.List[string]]::new()
        foreach ($Item in @($Current)) {
            if (-not $Item -or $Item -eq 'inputshare_filter') {
                continue
            }
            $Clean = if ($Item -eq ('inputshare_filter' + $Entry.Base)) { $Entry.Base } else { $Item }
            if (-not $Updated.Contains($Clean)) {
                $Updated.Add($Clean)
            }
        }
        if ($Updated.Count -gt 0) {
            Set-ItemProperty -Path $Entry.Path -Name UpperFilters -Value ([string[]]$Updated.ToArray()) -Type MultiString
        } else {
            Remove-ItemProperty -Path $Entry.Path -Name UpperFilters -ErrorAction SilentlyContinue
        }
    }
}

$SysDir = if (-not [Environment]::Is64BitProcess -and (Test-Path "$env:SystemRoot\Sysnative\pnputil.exe")) {
    "$env:SystemRoot\Sysnative"
} else {
    "$env:SystemRoot\System32"
}
$PnPUtil = Join-Path $SysDir 'pnputil.exe'
$Rundll32 = Join-Path $SysDir 'rundll32.exe'
$IsArm64 = $env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64'

$Inf = Join-Path $PSScriptRoot 'inputshare_filter.inf'
if (Test-Path $Inf) {
    $Section = if ($IsArm64) { 'DefaultUninstall.NTarm64' } else { 'DefaultUninstall.NTamd64' }
    & $Rundll32 setupapi.dll,InstallHinfSection $Section 132 $Inf | Out-Null
}
& sc.exe delete inputshare_filter 2>$null | Out-Null

$Drivers = & $PnPUtil /enum-drivers 2>$null | Out-String
$CurrentPub = $null
foreach ($Line in ($Drivers -split "`r?`n")) {
    if ($Line -match 'Published Name\s*:\s*(\S+\.inf)') {
        $CurrentPub = $Matches[1]
    } elseif ($Line -match 'Original Name\s*:\s*inputshare_filter\.inf' -and $CurrentPub) {
        & $PnPUtil /delete-driver $CurrentPub /uninstall /force 2>$null | Out-Null
        $CurrentPub = $null
    }
}

Write-Output 'Removed inputshare_filter registration. Reboot Windows to finish unloading the class filter.'
