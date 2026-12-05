param(
    [switch]$BackendServer,
    [switch]$FrontendServer
)

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$backendDir = Join-Path $projectRoot "backend"
$frontendDir = Join-Path $projectRoot "frontend"
$venvPython = Join-Path $projectRoot ".venv\Scripts\python.exe"

if ($BackendServer) {
    Set-Location $backendDir
    & $venvPython -m app.cli serve
    exit $LASTEXITCODE
}

if ($FrontendServer) {
    Set-Location $frontendDir
    $env:VITE_API_URL = "http://localhost:8000"
    npm run dev -- --host 127.0.0.1
    exit $LASTEXITCODE
}

try {
    if (-not (Test-Path -LiteralPath $venvPython)) {
        Write-Host "Creating project virtual environment..." -ForegroundColor Cyan
        $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
        if ($pythonCommand) {
            & python -m venv --system-site-packages (Join-Path $projectRoot ".venv")
        } else {
            $pyLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
            if ($pyLauncher) { & py.exe -3 -m venv --system-site-packages (Join-Path $projectRoot ".venv") }
        }
        if ($LASTEXITCODE -ne 0) { throw "Could not create .venv. Install Python 3 and try again." }
    }

    if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
        throw "Node.js/npm was not found. Install the current Node.js LTS release, then run start.bat again."
    }

    Write-Host "Installing backend dependencies..." -ForegroundColor Cyan
    & $venvPython -m pip install -r (Join-Path $backendDir "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "Backend dependency installation failed. Check your internet connection and Python version." }

    Write-Host "Installing frontend dependencies..." -ForegroundColor Cyan
    Push-Location $frontendDir
    try {
        & npm.cmd install --prefer-offline --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) { throw "Frontend dependency installation failed. Check your internet connection and Node.js installation." }
    } finally {
        Pop-Location
    }

    Write-Host "Starting the API and dashboard in separate windows..." -ForegroundColor Cyan
    $scriptPath = Join-Path $projectRoot "start.ps1"
    Start-Process -FilePath "powershell.exe" -WorkingDirectory $backendDir -ArgumentList @(
        "-NoExit", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$scriptPath`"", "-BackendServer"
    )
    Start-Process -FilePath "powershell.exe" -WorkingDirectory $frontendDir -ArgumentList @(
        "-NoExit", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$scriptPath`"", "-FrontendServer"
    )

    Start-Sleep -Seconds 2
    $dashboardUrl = "http://localhost:5173"
    try {
        Start-Process $dashboardUrl
    } catch {
        Write-Warning "Windows could not launch the default browser automatically. Open $dashboardUrl manually."
    }
    Write-Host ""
    Write-Host "CRUPA is starting. Dashboard: $dashboardUrl" -ForegroundColor Green
    Write-Host "API docs: http://localhost:8000/docs"
    Write-Host "Keep both server windows open while using the app. Close them to stop CRUPA."
} catch {
    Write-Error $_
    exit 1
}
