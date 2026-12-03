@echo off
setlocal
cd /d "%~dp0"
echo Launching TLS MITRE SIEM Setup...
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 "%~dp0setup_siem.py"
) else (
    python "%~dp0setup_siem.py"
)
pause
