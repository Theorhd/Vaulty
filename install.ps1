$ErrorActionPreference = 'Stop'

$Repo = 'Theorhd/Vaulty'
$BinName = 'vaulty.exe'
$InstallDir = if ($env:VAULTY_INSTALL_DIR) {
    $env:VAULTY_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'Programs\Vaulty\bin'
}
$RequestedVersion = $env:VAULTY_VERSION

function Resolve-Target {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $arch = $env:PROCESSOR_ARCHITEW6432
    }
    switch ($arch.ToUpperInvariant()) {
        'AMD64' { return 'x86_64-pc-windows-msvc' }
        'X64'   { return 'x86_64-pc-windows-msvc' }
        default { throw "Unsupported Windows architecture: $arch" }
    }
}

function Assert-ValidTag {
    param([string]$Tag)
    if ([string]::IsNullOrWhiteSpace($Tag) -or $Tag -notmatch '^[A-Za-z0-9._-]+$') {
        throw "Invalid release tag: '$Tag'"
    }
}

function Resolve-LatestTag {
    $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $release = Invoke-RestMethod -Uri $apiUrl -Headers @{ 'User-Agent' = 'vaulty-installer' }
    $tag = [string]$release.tag_name
    Assert-ValidTag -Tag $tag
    return $tag
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$target = Resolve-Target
$archive = "vaulty-$target.zip"

if ($RequestedVersion) {
    Assert-ValidTag -Tag $RequestedVersion
    $tag = $RequestedVersion
} else {
    Write-Host 'Resolving latest Vaulty release...'
    $tag = Resolve-LatestTag
}

$baseUrl = "https://github.com/$Repo/releases/download/$tag"
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vaulty-install-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $archivePath = Join-Path $tmpDir $archive
    $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'

    Write-Host "Downloading $archive ($tag)..."
    Invoke-WebRequest -Uri "$baseUrl/$archive" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

    $expected = $null
    foreach ($line in Get-Content -Path $sumsPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $archive) {
                $expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expected) {
        throw "Checksum entry for '$archive' not found in SHA256SUMS.txt"
    }

    $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for ${archive}: expected $expected, got $actual"
    }
    Write-Host 'Checksum verified (SHA-256).'

    $extractDir = Join-Path $tmpDir 'extract'
    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

    $extractedBin = Join-Path $extractDir $BinName
    if (-not (Test-Path -Path $extractedBin -PathType Leaf)) {
        throw "Extracted archive does not contain '$BinName'"
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $dest = Join-Path $InstallDir $BinName
    Copy-Item -Path $extractedBin -Destination $dest -Force
    Write-Host "Installed $BinName $tag to $dest"

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if ($userPath) {
        $entries = $userPath -split ';' | Where-Object { $_ -ne '' }
    }
    $alreadyOnPath = $entries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') }
    if (-not $alreadyOnPath) {
        $newPath = (@($entries) + $InstallDir) -join ';'
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH. Restart your terminal if 'vaulty' is not found."
    }

    Write-Host 'Ready! Run: vaulty --help  |  vaulty doctor  |  vaulty'
} finally {
    if (Test-Path -Path $tmpDir) {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
