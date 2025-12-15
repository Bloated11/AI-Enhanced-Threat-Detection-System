@echo off
REM AI-Enhanced Threat Detection System - Production Startup
REM Run from Administrator prompt for packet capture

echo ================================================
echo AI-Enhanced Threat Detection System
echo Production Mode
echo ================================================
echo.

REM Set production environment
set FLASK_ENV=production
set LOGGING_LEVEL=WARNING

REM Set API key (change this to your secure key)
set API_KEY=your-production-api-key

REM Optional: Set packet capture interface
REM set PACKET_INTERFACE=Ethernet

echo Configuration:
echo - Environment: %FLASK_ENV%
echo - API Key Required: True
echo - Database: threat_detection.db
echo - Logs: logs/
echo.

echo Starting Threat Detection System...
echo.

python app_v2.py

pause
