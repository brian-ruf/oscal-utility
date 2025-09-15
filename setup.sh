#!/bin/bash
clear

# Update submodules
git submodule update --init --recursive

# Navigate to src directory
cd src

# Setup virtual environment and install dependencies
./install_venv.sh

# Activate the virtual environment
if source venv/bin/activate && [ "$VIRTUAL_ENV" != "" ]; then
    echo "Virtual environment activated successfully"
    echo "Using Python: $(which python)"
    echo "Python version: $(python --version)"
    echo "Running application"
    python cccli.py --help
    echo ""
    echo "Note instead of 'cccli [arguments]` you must use 'python cccli.py [arguments]'"

else
    echo "Failed to activate virtual environment"
    exit 1
fi
