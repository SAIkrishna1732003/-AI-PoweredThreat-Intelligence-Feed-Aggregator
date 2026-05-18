#!/bin/bash
# ThreatPulse - Quick Setup & Run Script

echo "🛡️  ThreatPulse - AI Threat Intelligence Platform"
echo "=================================================="

# Check Python
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 not found. Please install Python 3.8+"
    exit 1
fi

# Install dependencies
echo "📦 Installing dependencies..."
pip install -r requirements.txt --quiet

# Check for Google API key
if [ -z "$GOOGLE_API_KEY" ]; then
    echo ""
    echo "⚠️  GOOGLE_API_KEY not set."
    echo "   Get your free key at: https://aistudio.google.com/"
    echo "   Run: export GOOGLE_API_KEY='your-key-here'"
    echo "   App will run with demo/fallback AI analysis."
    echo ""
fi

echo "🚀 Starting ThreatPulse..."
echo "   URL: http://localhost:5000"
echo "   Login: admin / admin123"
echo ""
python3 app.py
