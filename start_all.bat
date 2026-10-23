@echo off
cd /d "%~dp0"
echo ========================================================
echo   Launching Sentinel360 AI Enterprise Platform...
echo ========================================================
start "Sentinel360 Backend" cmd /k "python -m services.main"
start "Sentinel360 Console" cmd /k "cd apps\console && npm run dev"
echo.
echo Sentinel360 services launched in separate windows!
echo - Backend API ^& WebSockets: http://127.0.0.1:8000
echo - SOC Operations Console:   http://localhost:5173
echo.
