@echo off
chcp 65001 >nul
cd /d "%~dp0"
pushsniff.exe -ports 8081 -mode old
pause
