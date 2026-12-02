@echo off
chcp 65001 >nul
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo Python is not installed. Download it from https://www.python.org/downloads/
  echo  ^(tick "Add Python to PATH" during install^)
  pause
  exit /b
)

python -c "import playwright" 2>nul
if errorlevel 1 (
  echo Installing Playwright...
  python -m pip install playwright
  python -m playwright install chromium
)

rem لوحة التحكم: تفتح بالمتصفح الافتراضي، ومنها تبدأ التصفح وتفتح وتعدل الجلسات
python panel.py
pause
