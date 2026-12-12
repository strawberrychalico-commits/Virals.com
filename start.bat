@echo off
title My Media Vault server - KEEP THIS WINDOW OPEN
cd /d "%~dp0"
echo.
echo   ==========================================================
echo     KEEP THIS WINDOW OPEN while people use the website.
echo     Closing it turns the website off.
echo   ==========================================================
echo.
start "" http://localhost:8000
python server.py
pause
