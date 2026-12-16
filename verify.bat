@echo off
chcp 65001 >nul
pushd "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" verify.py
) else (
    python verify.py
)
set "EXIT_CODE=%ERRORLEVEL%"
popd
if not "%EXIT_CODE%"=="0" (
    echo.
    echo [VERIFY FAILED] Please fix the errors above and retry.
    exit /b %EXIT_CODE%
)
exit /b 0
