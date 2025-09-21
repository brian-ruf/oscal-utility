#!/bin/bash
clear

# Function to determine the correct Python command
get_python_cmd() {
    local best_cmd=""
    local best_version=0
    
    # Function to extract version number for comparison
    get_version_number() {
        local version_output="$1"
        if [[ $version_output =~ Python\ 3\.([0-9]+) ]]; then
            echo "${BASH_REMATCH[1]}"
        else
            echo "0"
        fi
    }
    
    # Function to check if Python version is 3.11, 3.12, or 3.13
    is_acceptable_version() {
        local version_num="$1"
        if [ "$version_num" -eq "11" ] || [ "$version_num" -eq "12" ] || [ "$version_num" -eq "13" ]; then
            return 0
        fi
        return 1
    }
    
    # List of Python commands to check, in order of preference (latest first)
    local python_commands=("python3.13" "python3.12" "python3.11" "python" "python3")
    
    for cmd in "${python_commands[@]}"; do
        if command -v "$cmd" &>/dev/null; then
            local version_output
            version_output=$($cmd --version 2>&1)
            local version_num
            version_num=$(get_version_number "$version_output")
            
            if is_acceptable_version "$version_num"; then
                # For versioned commands (python3.11, python3.12, python3.13), use them directly
                # For generic commands (python, python3), verify the version matches our requirements
                if [[ "$cmd" =~ ^python3\.(1[1-3])$ ]]; then
                    # This is a versioned command, use it
                    echo "$cmd"
                    return 0
                elif [ "$version_num" -gt "$best_version" ]; then
                    # This is a generic command with an acceptable version
                    best_cmd="$cmd"
                    best_version="$version_num"
                fi
            fi
        fi
    done
    
    # If we found an acceptable generic command, use it
    if [ -n "$best_cmd" ]; then
        echo "$best_cmd"
        return 0
    fi
    
    # No acceptable Python version found
    echo "none"
    return 1
}

# Get the correct Python command
PYTHON_CMD=$(get_python_cmd)
if [ "$PYTHON_CMD" == "none" ]; then
    echo "Error: Python 3.11, 3.12, or 3.13 is required but not found."
    echo "Please install Python 3.11, 3.12, or 3.13 and try again."
    exit 1
fi

echo "Using Python command: $PYTHON_CMD ($(${PYTHON_CMD} --version 2>&1))"

if [ ! -d "venv" ]; then
    echo "Creating virtual environment"
    ${PYTHON_CMD} -m venv --without-pip "venv"
    if [ $? -ne 0 ]; then
        echo "Error: Failed to create virtual environment"
        exit 1
    fi
    
    echo "Installing pip manually (ensurepip not available)"
    # Try to install pip using get-pip.py
    if ! curl -s https://bootstrap.pypa.io/get-pip.py | venv/bin/python; then
        echo "Error: Failed to install pip using get-pip.py"
        echo "Trying alternative method..."
        
        # Alternative: try using the system pip to install into the venv
        if command -v pip3 &>/dev/null; then
            pip3 install --target venv/lib/python*/site-packages/ pip
        elif command -v pip &>/dev/null; then
            pip install --target venv/lib/python*/site-packages/ pip
        else
            echo "Error: No method available to install pip"
            echo "Please install pip manually or use a Python distribution that includes ensurepip"
            exit 1
        fi
    fi
else
    echo "Virtual environment already exists."
fi

echo "Activating virtual environment"
source venv/bin/activate

echo "Checking for PIP upgrade in virtual environment"
if ! venv/bin/python -m pip install --upgrade pip; then
    echo "Warning: Failed to upgrade pip, but continuing..."
fi

echo "Installing requirements.txt"
if [ -f "requirements.txt" ]; then
    venv/bin/python -m pip install -r requirements.txt
    if [ $? -ne 0 ]; then
        echo "Error: Failed to install requirements from requirements.txt"
        exit 1
    fi
else
    echo "No requirements.txt found, skipping package installation"
fi

echo ""
echo "Virtual environment setup complete!"
echo "To activate the environment in the future, run:"
echo "source venv/bin/activate"

