@echo off
chcp 65001 >nul
cd /d "%~dp0"
rem يربط ملفات .apilog بلوحة الإعدادات: نقرتين على الملف تفتحه باللوحة (للمستخدم الحالي، بدون صلاحيات مدير)

set "PYW="
for /f "delims=" %%i in ('where pythonw 2^>nul') do if not defined PYW set "PYW=%%i"
if not defined PYW (
  echo pythonw.exe not found. Install Python from https://www.python.org/downloads/
  pause
  exit /b
)

reg add "HKCU\Software\Classes\.apilog" /ve /d "APIBrowser.Session" /f >nul
reg add "HKCU\Software\Classes\APIBrowser.Session" /ve /d "API Browser Session" /f >nul
reg add "HKCU\Software\Classes\APIBrowser.Session\DefaultIcon" /ve /d "%SystemRoot%\System32\imageres.dll,-102" /f >nul
reg add "HKCU\Software\Classes\APIBrowser.Session\shell\open\command" /ve /d "\"%PYW%\" \"%~dp0panel.py\" \"%%1\"" /f >nul

echo.
echo Done. Double-click any .apilog file to open it in the panel.
echo تم. انقر نقرتين على أي ملف .apilog لفتحه بلوحة الإعدادات.
echo (If you move this folder, run register.bat again)
pause
