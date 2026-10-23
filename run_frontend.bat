@echo off
cd /d "%~dp0apps\console"
echo ========================================================
echo   Starting Sentinel360 AI SOC Console & Companion...
echo   Open: http://localhost:5173
echo ========================================================
npm run dev
pause
