@echo off
echo ThreatPulse - AI Threat Intelligence Platform
echo ================================================

echo Installing dependencies...
pip install -r requirements.txt

echo.
echo Set your Google API key:
echo   set GOOGLE_API_KEY=your-key-here
echo   Get key at: https://aistudio.google.com/
echo.

echo Starting ThreatPulse...
echo URL: http://localhost:5000
echo Login: admin / admin123
echo.
python app.py
pause
