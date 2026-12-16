param(
    [ValidateSet('x64', 'arm64')]
    [string]$Arch = 'x64',
    [string]$OutDir = '',
    [switch]$TestSign
)

$ErrorActionPreference = 'Stop'
$Root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if (-not $OutDir) {
    $OutDir = Join-Path $Root "target\windows\driver\$Arch"
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$Kit = $env:WDKContentRoot
if (-not $Kit) {
    $Kit = 'C:\Program Files (x86)\Windows Kits\10'
}
if (-not (Test-Path "$Kit\Include\wdf\kmdf")) {
    throw "Windows Driver Kit not found under $Kit"
}

$SdkVer = Get-ChildItem "$Kit\Include" -Directory |
    Where-Object { Test-Path (Join-Path $_.FullName 'km\ntddk.h') } |
    Sort-Object Name -Descending |
    Select-Object -First 1 -ExpandProperty Name
if (-not $SdkVer) { throw "WDK kernel headers not found under $Kit\Include" }

$KmdfVer = '1.15'
if (-not (Test-Path "$Kit\Include\wdf\kmdf\$KmdfVer\wdf.h")) {
    throw "KMDF $KmdfVer headers not found under $Kit\Include\wdf\kmdf"
}

$Cl = $null
$VsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $VsWhere) {
    $Cl = & $VsWhere -latest -products '*' -find "VC\Tools\MSVC\**\bin\Hostx64\$Arch\cl.exe" |
        Sort-Object -Descending | Select-Object -First 1
}
if (-not $Cl) { $Cl = (Get-Command cl.exe -ErrorAction SilentlyContinue).Source }
if (-not $Cl) { throw "MSVC compiler for $Arch not found" }
$VcBin = Split-Path $Cl
$VcLib = [IO.Path]::GetFullPath((Join-Path $VcBin "..\..\..\lib\$Arch"))
$Link = Join-Path $VcBin 'link.exe'

$KmInc = "$Kit\Include\$SdkVer\km"
$KmCrtInc = "$Kit\Include\$SdkVer\km\crt"
$SharedInc = "$Kit\Include\$SdkVer\shared"
$WdfInc = "$Kit\Include\wdf\kmdf\$KmdfVer"
$VcInc = [IO.Path]::GetFullPath((Join-Path $VcBin '..\..\..\include'))
$KmLib = "$Kit\Lib\$SdkVer\km\$Arch"
$WdfLib = "$Kit\Lib\wdf\kmdf\$Arch\$KmdfVer"

$Obj = Join-Path $OutDir 'inputshare_filter.obj'
$Sys = Join-Path $OutDir 'inputshare_filter.sys'
$Src = Join-Path $PSScriptRoot 'inputshare_filter.c'
$InfSrc = Join-Path $PSScriptRoot 'inputshare_filter.inf'
$InfDst = Join-Path $OutDir 'inputshare_filter.inf'

$ArchDef = if ($Arch -eq 'arm64') { '_ARM64_' } else { '_AMD64_' }
$Machine = if ($Arch -eq 'arm64') { 'ARM64' } else { 'X64' }
$InfArch = if ($Arch -eq 'arm64') { 'NTarm64' } else { 'NTamd64' }
$CatOs = if ($Arch -eq 'arm64') { '10_VB_ARM64' } else { '10_VB_X64' }

$Pdb = Join-Path $OutDir 'inputshare_filter.pdb'
& $Cl /nologo /c /kernel /W4 /WX /wd4324 /O2 /Zi /GS /sdl /guard:cf `
    /D $ArchDef /D "_WIN64" /D "NTDDI_VERSION=0x0A000008" /D "_WIN32_WINNT=0x0A00" /D "KMDF_VERSION_MAJOR=1" /D "KMDF_VERSION_MINOR=15" `
    /I $KmInc /I $KmCrtInc /I $SharedInc /I $WdfInc /I $VcInc /I $PSScriptRoot `
    "/Fo$Obj" "/Fd$Pdb" $Src
if ($LASTEXITCODE -ne 0) { throw 'Driver compilation failed' }

& $Link /nologo /DRIVER /KERNEL /SUBSYSTEM:NATIVE,10.00 /MACHINE:$Machine /INCREMENTAL:NO `
    /ENTRY:FxDriverEntry /NODEFAULTLIB /INTEGRITYCHECK /guard:cf `
    /LIBPATH:$KmLib /LIBPATH:$WdfLib /LIBPATH:$VcLib `
    /OUT:$Sys $Obj `
    ntoskrnl.lib hal.lib wmilib.lib wdfdriverentry.lib wdfldr.lib bufferoverflowfastfailk.lib
if ($LASTEXITCODE -ne 0) { throw 'Driver link failed' }

$Version = '1.0.0.0'
$CargoToml = Join-Path $Root 'Cargo.toml'
if (Test-Path $CargoToml) {
    $m = Select-String -Path $CargoToml -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if ($m) { $Version = "$($m.Matches.Groups[1].Value).0" }
}
$InfText = (Get-Content $InfSrc -Raw)
if ($Arch -eq 'arm64') {
    $InfText = $InfText -replace 'NTamd64', 'NTarm64'
}
$StampInf = Join-Path "$Kit\bin\$SdkVer\x86" 'stampinf.exe'
if (-not (Test-Path $StampInf)) { $StampInf = Join-Path "$Kit\bin\$SdkVer\x64" 'stampinf.exe' }
Set-Content -Path $InfDst -Value $InfText -Encoding Ascii
if (Test-Path $StampInf) {
    $StampArch = if ($Arch -eq 'arm64') { 'arm64' } else { 'amd64' }
    & $StampInf -f $InfDst -d '*' -v $Version -a $StampArch -k '1.15' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'stampinf failed' }
}

$InfVerif = Join-Path "$Kit\Tools\$SdkVer\x64" 'infverif.exe'
if (Test-Path $InfVerif) {
    & $InfVerif /v /u $InfDst
    if ($LASTEXITCODE -ne 0) { throw 'infverif failed' }
}

$Inf2Cat = Join-Path "$Kit\bin\$SdkVer\x86" 'Inf2Cat.exe'
if (-not (Test-Path $Inf2Cat)) { throw 'Inf2Cat.exe not found' }
& $Inf2Cat /driver:$OutDir /os:$CatOs
if ($LASTEXITCODE -ne 0) { throw 'Inf2Cat failed' }

Copy-Item (Join-Path $PSScriptRoot 'install.ps1') (Join-Path $OutDir 'install.ps1') -Force
Copy-Item (Join-Path $PSScriptRoot 'uninstall.ps1') (Join-Path $OutDir 'uninstall.ps1') -Force

if ($TestSign) {
    $SignTool = Join-Path "$Kit\bin\$SdkVer\x64" 'signtool.exe'
    $MakeCert = Join-Path "$Kit\bin\$SdkVer\x64" 'MakeCert.exe'
    $Cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=InputShare Test Driver' } | Select-Object -First 1
    if (-not $Cert) {
        $Cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=InputShare Test Driver' -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(3)
    }
    $CerPath = Join-Path $OutDir 'InputShareTest.cer'
    Export-Certificate -Cert $Cert -FilePath $CerPath -Force | Out-Null
    & $SignTool sign /v /fd SHA256 /sha1 $Cert.Thumbprint $Sys (Join-Path $OutDir 'inputshare_filter.cat')
    if ($LASTEXITCODE -ne 0) { throw 'signtool failed' }
}

Write-Output $OutDir
