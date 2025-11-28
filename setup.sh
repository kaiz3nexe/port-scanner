#!/bin/bash
# Quick setup script for the port scanner

echo "=========================================="
echo "Port Scanner - Setup Script"
echo "=========================================="
echo ""

# Check Python version
echo "[1/4] Checking Python version..."
python3 --version

if [ $? -ne 0 ]; then
    echo "Error: Python 3 is not installed or not in PATH"
    exit 1
fi

# Create virtual environment (optional but recommended)
echo ""
echo "[2/4] Creating virtual environment (optional)..."
read -p "Create virtual environment? (y/n): " create_venv

if [ "$create_venv" = "y" ]; then
    python3 -m venv venv
    echo "Virtual environment created. Activate it with:"
    echo "  source venv/bin/activate  # Linux/Mac"
    echo "  venv\\Scripts\\activate     # Windows"
    echo ""
    read -p "Press Enter to continue..."
fi

# Install dependencies
echo ""
echo "[3/4] Installing dependencies..."
pip3 install -r requirements.txt

if [ $? -ne 0 ]; then
    echo "Warning: Some dependencies may not have been installed"
fi

# Make scripts executable
echo ""
echo "[4/4] Making scripts executable..."
chmod +x main.py
chmod +x examples.py
chmod +x test_scanner.py

echo ""
echo "=========================================="
echo "Setup Complete!"
echo "=========================================="
echo ""
echo "Quick Start:"
echo "  1. Test the scanner: ./test_scanner.py"
echo "  2. Run examples:     ./examples.py"
echo "  3. Scan a target:    ./main.py localhost --fast"
echo ""
echo "For full usage:        ./main.py --help"
echo "=========================================="
