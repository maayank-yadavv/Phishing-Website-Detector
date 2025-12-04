#!/bin/bash

# Phishing Detector - Quick Setup Script

echo "========================================"
echo "  PHISHING DETECTOR - SETUP SCRIPT"
echo "========================================"
echo ""

# Check Python version
echo "Checking Python installation..."
if command -v python3 &>/dev/null; then
    PYTHON_CMD=python3
    PIP_CMD=pip3
elif command -v python &>/dev/null; then
    PYTHON_CMD=python
    PIP_CMD=pip
else
    echo "Error: Python is not installed!"
    echo "Please install Python 3.8 or higher and try again."
    exit 1
fi

PYTHON_VERSION=$($PYTHON_CMD --version 2>&1 | awk '{print $2}')
echo "Found Python $PYTHON_VERSION"
echo ""

# Install dependencies
echo "Installing dependencies..."
$PIP_CMD install -r requirements.txt

if [ $? -eq 0 ]; then
    echo ""
    echo "✓ Dependencies installed successfully!"
else
    echo ""
    echo "✗ Failed to install dependencies."
    echo "Please check the error messages above."
    exit 1
fi

echo ""
echo "========================================"
echo "  Training the model..."
echo "========================================"
echo ""

# Train the model
$PYTHON_CMD phishing_detector.py

if [ $? -eq 0 ]; then
    echo ""
    echo "✓ Model trained successfully!"
else
    echo ""
    echo "✗ Failed to train model."
    exit 1
fi

echo ""
echo "========================================"
echo "  SETUP COMPLETE!"
echo "========================================"
echo ""
echo "You can now use the Phishing Detector:"
echo ""
echo "1. Web Interface:"
echo "   $PYTHON_CMD app.py"
echo "   Then open http://localhost:5000"
echo ""
echo "2. Command Line:"
echo "   $PYTHON_CMD detect.py -u <URL>"
echo "   $PYTHON_CMD detect.py -i  (interactive)"
echo ""
echo "3. Quick test:"
echo "   $PYTHON_CMD detect.py -u https://www.google.com"
echo ""
echo "See README.md for complete documentation."
echo ""
