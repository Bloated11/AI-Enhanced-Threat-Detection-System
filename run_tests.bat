@echo off
echo Testing AI-Enhanced Threat Detection System...
echo ================================================

cd /d "C:\Users\manoj\OneDrive\Desktop\SEC"

echo.
echo Running quick test...
python quick_test.py

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ================================================
    echo All tests passed! System is ready to use.
    echo ================================================
    echo.
    echo To start the web interface, run:
    echo   python app.py
    echo.
    echo Then open http://localhost:5000 in your browser
) else (
    echo.
    echo Test failed!
)

pause
