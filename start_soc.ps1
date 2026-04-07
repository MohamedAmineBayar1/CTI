# CyberSentinel SOC Startup Script

# Kill any existing processes on the default ports
$ports = @(5001, 3001, 5173)
foreach ($port in $ports) {
    $procId = (Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue).OwningProcess
    if ($procId) {
        Write-Host "Stopping existing process on port $port (PID: $procId)..." -ForegroundColor Yellow
        Stop-Process -Id $procId -Force
    }
}

Write-Host "Starting CyberSentinel (AI engine, Flask API, Node backend, React frontend)..." -ForegroundColor Cyan

# Start AI Engine (Port 5001)
Start-Job -Name "AI_Engine" -ScriptBlock {
    param($root)
    Set-Location -Path "$root\cybersentinel\ai_engine"
    python app.py
} -ArgumentList $PSScriptRoot

# Start Backend (Port 3001)
Start-Job -Name "Backend" -ScriptBlock {
    param($root)
    Set-Location -Path "$root\cybersentinel\backend"
    node server.js
} -ArgumentList $PSScriptRoot

# Start Frontend (Port 5173)
Start-Job -Name "Frontend" -ScriptBlock {
    param($root)
    Set-Location -Path "$root\cybersentinel\frontend"
    npm run dev
} -ArgumentList $PSScriptRoot

Write-Host "All services are starting in the background." -ForegroundColor Green
Write-Host "AI Engine (Flask): http://localhost:5001"
Write-Host "Backend API (Express): http://localhost:3001"
Write-Host "Frontend (Vite): http://localhost:5173"
Write-Host "Use 'Get-Job' to check status or 'Receive-Job -Name <Name>' to see output."
