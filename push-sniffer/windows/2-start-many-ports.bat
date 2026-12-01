@echo off
chcp 65001 >nul
cd /d "%~dp0"
pushsniff.exe -ports 80,8080,8081,8088,8000,4370,7788
pause
