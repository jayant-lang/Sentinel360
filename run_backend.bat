@echo off
cd /d "%~dp0"
echo ========================================================
echo   Starting Sentinel360 AI Backend Control Plane...
echo   Listening on http://127.0.0.1:8000
echo ========================================================
python -m services.main
pause
