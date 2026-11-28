@echo off
rem SafeBrowse launcher: prefer packaged exe (no console window), fallback to source mode
set "EXE=%~dp0dist\SafeBrowse\SafeBrowse.exe"
if exist "%EXE%" (
    start "" "%EXE%"
    exit /b
)
start /min python "%~dp0main.py"
