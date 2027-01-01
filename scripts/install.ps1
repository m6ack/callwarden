# NanoWarden zero-dependency installer for Windows (x64).
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Version v1.0.0 -Prefix "$env:USERPROFILE\.local"
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -FromLocal dist\nanowarden-v1.0.0-x86_64-pc-windows-msvc.zip -Checksums dist\SHA256SUMS.txt
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -Version v1.3.0 -WithDashboard
#   powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -FromLocal dist\nanowarden-v1.3.0-<target>.zip -WithDashboard -FromLocalDashboard dist\nanowarden-dashboard-v1.3.0-<target>.zip -Checksums dist\SHA256SUMS.txt
#
# The optional dashboard is NEVER installed by default: pass -WithDashboard
# to additionally verify and install nanowarden-dashboard from its own archive.
#
# SHA-256 verification is mandatory: a missing entry or a single tampered byte
# aborts installation with a non-zero exit code before anything is installed.

[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$Prefix = $(Join-Path $env:USERPROFILE ".local"),
    [string]$FromLocal = "",
    [string]$Checksums = "",
    [string]$FromLocalDashboard = "",
    [switch]$WithDashboard,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoSlug = "m6ack/nanowarden"
$Target = "x86_64-pc-windows-msvc"

if (-not [Environment]::Is64BitOperatingSystem) {
    Write-Error "Unsupported Windows architecture: prebuilt packages require x64."
    exit 1
}

if ($FromLocalDashboard -ne "" -and -not $WithDashboard) {
    Write-Error "-FromLocalDashboard requires -WithDashboard."
    exit 2
}

function Verify-Archive {
    param(
        [string]$ArchivePath,
        [string]$AssetName,
        [string]$SumsPath
    )
    $expected = $null
    foreach ($line in (Get-Content -Path $SumsPath)) {
        $parts = $line.Trim() -split '\s+', 2
        if ($parts.Length -eq 2) {
            $name = $parts[1].TrimStart('*')
            if ($name -eq $AssetName) {
                $expected = $parts[0].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expected) {
        Write-Error "No SHA-256 entry for $AssetName in $SumsPath"
        exit 1
    }
    $actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Write-Error "SHA-256 verification FAILED for ${AssetName}: expected $expected, actual $actual. Refusing to install an unverified or tampered artifact."
        exit 1
    }
    Write-Host "[install] SHA-256 verified: $actual"
}

if ($FromLocal -ne "") {
    if ($Checksums -eq "") {
        $sibling = Join-Path (Split-Path -Parent $FromLocal) "SHA256SUMS.txt"
        if (Test-Path $sibling) {
            $Checksums = $sibling
        } else {
            Write-Error "-FromLocal requires -Checksums <SHA256SUMS.txt> (mandatory SHA-256 check)."
            exit 2
        }
    }
    if (-not (Test-Path $FromLocal)) {
        Write-Error "Local archive not found: $FromLocal"
        exit 1
    }
    if (-not (Test-Path $Checksums)) {
        Write-Error "Checksums file not found: $Checksums"
        exit 1
    }
    $asset = Split-Path -Leaf $FromLocal
    if ($WithDashboard) {
        if ($FromLocalDashboard -ne "") {
            if (-not (Test-Path $FromLocalDashboard)) {
                Write-Error "Local dashboard archive not found: $FromLocalDashboard"
                exit 1
            }
            $dashboardArchive = $FromLocalDashboard
            $dashboardAsset = Split-Path -Leaf $FromLocalDashboard
        } else {
            if ($asset.StartsWith("nanowarden-")) {
                $dashboardAsset = "nanowarden-dashboard-" + $asset.Substring("nanowarden-".Length)
                $dashboardArchive = Join-Path (Split-Path -Parent $FromLocal) $dashboardAsset
            } else {
                Write-Error "Cannot derive dashboard archive name from $asset; pass -FromLocalDashboard <archive>."
                exit 2
            }
            if (-not (Test-Path $dashboardArchive)) {
                Write-Error "Local dashboard archive not found: $dashboardArchive (pass -FromLocalDashboard)."
                exit 1
            }
        }
    }
} elseif ($Version -ne "") {
    if (-not $Version.StartsWith("v")) { $Version = "v$Version" }
    $asset = "nanowarden-$Version-$Target.zip"
} else {
    $asset = "nanowarden-<latest>-$Target.zip"
}

if ($DryRun) {
    Write-Host "[dry-run] platform:   Windows x64 ($Target)"
    if ($FromLocal -ne "") {
        Write-Host "[dry-run] archive:    $FromLocal"
        Write-Host "[dry-run] checksums:  $Checksums"
    } else {
        if ($Version -ne "") {
            Write-Host "[dry-run] version:    $Version"
        } else {
            Write-Host "[dry-run] version:    latest GitHub release"
        }
        Write-Host "[dry-run] url:        https://github.com/$RepoSlug/releases/download/$Version/$asset"
        Write-Host "[dry-run] checksums:  SHA256SUMS.txt from the same release"
    }
    Write-Host "[dry-run] install to: $Prefix\bin and $Prefix\lib"
    if ($WithDashboard) {
        Write-Host "[dry-run] dashboard:  optional nanowarden-dashboard-<tag>-$Target.zip (verify SHA-256, install bin\nanowarden-dashboard.exe)"
    }
    Write-Host "[dry-run] would verify SHA-256 before installing"
    exit 0
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cw-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    if ($FromLocal -ne "") {
        $archive = $FromLocal
        $sums = $Checksums
    } else {
        if ($Version -eq "") {
            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoSlug/releases/latest" -Headers @{ "User-Agent" = "nanowarden-installer" }
            $Version = $release.tag_name
            if (-not $Version.StartsWith("v")) {
                Write-Error "Could not determine latest release tag; pass -Version vX.Y.Z."
                exit 1
            }
            $asset = "nanowarden-$Version-$Target.zip"
        }
        $baseUrl = "https://github.com/$RepoSlug/releases/download/$Version"
        $archive = Join-Path $tmp $asset
        $sums = Join-Path $tmp "SHA256SUMS.txt"
        Write-Host "[install] downloading $asset ($Version)..."
        Invoke-WebRequest -Uri "$baseUrl/$asset" -OutFile $archive -UseBasicParsing
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sums -UseBasicParsing
        if ($WithDashboard) {
            $dashboardAsset = "nanowarden-dashboard-$Version-$Target.zip"
            $dashboardArchive = Join-Path $tmp $dashboardAsset
            Write-Host "[install] downloading $dashboardAsset ($Version)..."
            Invoke-WebRequest -Uri "$baseUrl/$dashboardAsset" -OutFile $dashboardArchive -UseBasicParsing
        }
    }

    $asset = Split-Path -Leaf $archive
    Verify-Archive -ArchivePath $archive -AssetName $asset -SumsPath $sums
    if ($WithDashboard) {
        $dashboardAsset = Split-Path -Leaf $dashboardArchive
        Verify-Archive -ArchivePath $dashboardArchive -AssetName $dashboardAsset -SumsPath $sums
    }

    $extract = Join-Path $tmp "extract"
    Expand-Archive -Path $archive -DestinationPath $extract -Force
    $warden = Join-Path $extract "bin\warden.exe"
    $gateway = Join-Path $extract "bin\nanowarden-gateway.exe"
    $dll = Join-Path $extract "lib\nanowarden_ffi.dll"
    if (-not (Test-Path $warden) -or -not (Test-Path $gateway) -or -not (Test-Path $dll)) {
        Write-Error "Archive is missing expected bin/ or lib/ files."
        exit 1
    }

    $binDir = Join-Path $Prefix "bin"
    $libDir = Join-Path $Prefix "lib"
    $policyDir = Join-Path $Prefix "share\nanowarden\policies"
    New-Item -ItemType Directory -Path $binDir, $libDir, $policyDir -Force | Out-Null
    Copy-Item $warden $binDir -Force
    Copy-Item $gateway $binDir -Force
    Copy-Item $dll $libDir -Force
    Get-ChildItem (Join-Path $extract "policies") -Filter "*.json" -ErrorAction SilentlyContinue |
        ForEach-Object { Copy-Item $_.FullName $policyDir -Force }
    # Ship the bundled OpenClaw plugin beside the binaries so
    # `warden openclaw install` works fully offline (no git clone).
    $probeSrc = Join-Path $extract "share\nanowarden\probes\openclaw"
    if (Test-Path $probeSrc) {
        $probeDir = Join-Path $Prefix "share\nanowarden\probes\openclaw"
        New-Item -ItemType Directory -Path $probeDir -Force | Out-Null
        Copy-Item (Join-Path $probeSrc "*") $probeDir -Force
    }

    Write-Host "[install] installed into $Prefix"
    & (Join-Path $binDir "warden.exe") --version
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Installed warden failed to run."
        exit 1
    }

    if ($WithDashboard) {
        $dashExtract = Join-Path $tmp "dashboard-extract"
        Expand-Archive -Path $dashboardArchive -DestinationPath $dashExtract -Force
        $dashBin = Join-Path $dashExtract "bin\nanowarden-dashboard.exe"
        if (-not (Test-Path $dashBin)) {
            Write-Error "Dashboard archive is missing bin\nanowarden-dashboard.exe."
            exit 1
        }
        Copy-Item $dashBin $binDir -Force
        Write-Host "[install] installed optional dashboard: $(Join-Path $binDir 'nanowarden-dashboard.exe')"
        & (Join-Path $binDir "nanowarden-dashboard.exe") --version
        if ($LASTEXITCODE -ne 0) {
            Write-Error "Installed nanowarden-dashboard failed to run."
            exit 1
        }
    }
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($userPath -notlike "*$binDir*") {
        Write-Host "[install] add to PATH: [Environment]::SetEnvironmentVariable('Path', `"$binDir;`$env:Path`", 'User')"
    }
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
