@echo off
chcp 65001 >nul
cd /d "%~dp0"
where pythonw >nul 2>nul
if errorlevel 1 (
  echo Python is not installed. Download it from https://www.python.org/downloads/
  pause
  exit /b
)
rem لوحة الإعدادات: برنامج مستقل يفتح ملفات الجلسات (.apilog) ويعدلها
start "" pythonw "%~dp0panel.py" %*
