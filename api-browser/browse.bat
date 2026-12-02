@echo off
chcp 65001 >nul
cd /d "%~dp0"
rem تشغيل المتصفح مباشرة بدون اللوحة (يقبل نفس الخيارات: --url --only --ignore ...)
python api_browser.py %*
pause
