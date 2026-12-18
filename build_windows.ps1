param(
    [string]$Version = "1.4.0",
    [string]$PythonExe = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

$VenvDir = Join-Path $RepoRoot ".venv-build"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {
    if ($PythonExe) {
        & $PythonExe -m venv $VenvDir
    } elseif (Get-Command uv -ErrorAction SilentlyContinue) {
        uv venv $VenvDir --python 3.12 --seed
    } else {
        $Found = $null
        foreach ($v in @("3.12", "3.13", "3.11", "3.10", "3.9")) {
            $p = & py "-$v" -c "import sys; print(sys.executable)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $p) {
                $Found = $p.Trim()
                break
            }
        }
        if (-not $Found) {
            throw "No compatible Python 3.9-3.13 interpreter found. Install Python 3.12 or uv."
        }
        & $Found -m venv $VenvDir
    }
}

Write-Host "[XPT] Using build interpreter: $VenvPython"
& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install "kivy>=2.3.0" "pyinstaller>=6.0.0" "opencv-python-headless"

$DistAppDir = Join-Path $RepoRoot "dist\FWFE1"
$ZipName = "FWFE1-v$Version-Windows-x64.zip"
$ZipPath = Join-Path $RepoRoot "dist\$ZipName"

if (Test-Path $DistAppDir) { Remove-Item -Recurse -Force $DistAppDir }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }

$PyInstallerArgs = @(
    "-m", "PyInstaller",
    "--noconfirm",
    "--clean",
    "xpt_windows.spec"
)

Write-Host "[XPT] Running PyInstaller..."
& $VenvPython @PyInstallerArgs
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed with exit code $LASTEXITCODE"
}

$ExePath = Join-Path $DistAppDir "FWFE1.exe"
if (-not (Test-Path $ExePath)) {
    throw "Expected executable not found at $ExePath"
}

Copy-Item (Join-Path $RepoRoot "LICENSE") -Destination $DistAppDir -Force
Copy-Item (Join-Path $RepoRoot "README.md") -Destination $DistAppDir -Force

Write-Host "[XPT] Packaging portable archive: $ZipPath"
Compress-Archive -Path $DistAppDir -DestinationPath $ZipPath -Force

Get-Item $ExePath, $ZipPath | Select-Object Name, Length, FullName
