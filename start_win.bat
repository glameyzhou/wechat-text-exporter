@echo off
chcp 65001 >nul
cd /d "%~dp0"
where python >nul 2>&1
if %errorlevel%==0 (
  python app.py ui
) else (
  where py >nul 2>&1
  if %errorlevel%==0 (
    py -3 app.py ui
  ) else (
    echo 未检测到 Python 3，请先安装 Python 3.9 或更高版本。
    pause
  )
)
