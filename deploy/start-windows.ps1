$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$Python = Join-Path $PWD ".venv\Scripts\python.exe"
if (!(Test-Path $Python)) { throw "Create .venv and install requirements.txt first." }
if (!(Test-Path ".env") -and !$env:FH_ENV_FILE -and !$env:FH_SECRET) {
    & $Python setup_local.py
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
& $Python run_local.py
exit $LASTEXITCODE
