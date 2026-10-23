@echo off
setlocal
cd /d "%~dp0"
title Sentinel360 AI - Live Cyber & AI Defense Test Suite

echo ========================================================================
echo       SENTINEL360 AI - LIVE PENETRATION & DEFENSE TEST SUITE
echo ========================================================================
echo.

if "%1"=="" (
    python run_live_test.py
) else (
    python run_live_test.py %1
)

pause
