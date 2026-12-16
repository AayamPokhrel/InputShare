param(
    [ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')]
    [string]$Target = 'x86_64-pc-windows-msvc'
)

$ErrorActionPreference = 'Stop'
$Root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
Push-Location $Root
try {
    & cargo build --workspace --locked --release --target $Target --config "target.$Target.rustflags=['-C', 'target-feature=+crt-static']"
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed' }
    $Metadata = (& cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0) { throw 'Cargo metadata failed' }
    $Version = ($Metadata.packages | Where-Object name -eq 'inputshare').version
    $Dist = Join-Path $Metadata.target_directory "windows\$Target"
    $Bin = Join-Path $Dist 'bin'
    New-Item -ItemType Directory -Path $Bin -Force | Out-Null
    $Programs = foreach ($Name in 'inputshare', 'inputshare-agent', 'inputshare-helper', 'inputshare-desktop') {
        Copy-Item -LiteralPath (Join-Path $Metadata.target_directory "$Target\release\$Name.exe") -Destination $Bin -Force -PassThru
    }
    $Arch = if ($Target -like 'aarch64-*') { 'arm64' } else { 'x64' }
    $Licenses = @(
        Copy-Item LICENSE (Join-Path $Dist 'LICENSE') -Force -PassThru
        Copy-Item assets\fonts\OFL.txt (Join-Path $Dist 'Inter-LICENSE') -Force -PassThru
        Copy-Item assets\icons\LICENSE (Join-Path $Dist 'Lucide-LICENSE') -Force -PassThru
    )
    $Portable = Join-Path $Dist "InputShare-$Version-$Arch-portable.zip"
    Compress-Archive -LiteralPath ($Programs + $Licenses).FullName -DestinationPath $Portable -Force
    Write-Output $Portable
    $Compiler = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if (-not $Compiler) {
        $Candidates = @(
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe')
        )
        $Compiler = $Candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if (-not $Compiler) { throw 'Inno Setup 6 is required to build the installer' }
    & $Compiler "/DProductVersion=$Version" "/DBuildDir=$Bin" "/DDistDir=$Dist" "/DTargetArch=$Arch" packaging\windows\inputshare.iss
    if ($LASTEXITCODE -ne 0) { throw 'Installer compilation failed' }
    Write-Output (Join-Path $Dist "InputShare-$Version-$Arch-setup.exe")
} finally {
    Pop-Location
}
