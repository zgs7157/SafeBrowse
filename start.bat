@echo off
rem SafeBrowse launcher: prefer packaged exe (no console window), fallback to source mode
set "EXE=D:\SafeBrowse\dist\SafeBrowse\SafeBrowse.exe"
if exist "%EXE%" (
    start "" "%EXE%"
    exit /b
)
start /min "C:\Python314\python.exe" D:\SafeBrowse\main.py
