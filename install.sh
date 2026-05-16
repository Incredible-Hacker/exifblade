#!/bin/bash

###############################################################################
# ExifBlade Installation Script
###############################################################################

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Print banner
print_banner() {
    echo -e "${RED}"
    echo " ███████╗██╗  ██╗██╗███████╗██████╗ ██╗      █████╗ ██████╗ ███████╗"
    echo " ██╔════╝╚██╗██╔╝██║██╔════╝██╔══██╗██║     ██╔══██╗██╔══██╗██╔════╝"
    echo " █████╗   ╚███╔╝ ██║█████╗  ██████╔╝██║     ███████║██║  ██║█████╗  "
    echo " ██╔══╝   ██╔██╗ ██║██╔══╝  ██╔══██╗██║     ██╔══██║██║  ██║██╔══╝  "
    echo " ███████╗██╔╝ ██╗██║██║     ██████╔╝███████╗██║  ██║██████╔╝███████╗"
    echo " ╚══════╝╚═╝  ╚═╝╚═╝╚═╝     ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝"
    echo -e "${NC}"
    echo "  ExifBlade - Malicious Metadata Tool"
    echo ""
}

# Print success message
success() {
    echo -e "${GREEN}✓ $1${NC}"
}

# Print info message
info() {
    echo -e "${BLUE}• $1${NC}"
}

# Print warning message
warn() {
    echo -e "${YELLOW}⚠ $1${NC}"
}

# Print error message
error() {
    echo -e "${RED}✗ $1${NC}"
}

# Check for Python
check_python() {
    info "Checking Python installation..."
    if command -v python3 &> /dev/null; then
        PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
        success "Python 3 found: $PYTHON_VERSION"
        PYTHON_CMD="python3"
    elif command -v python &> /dev/null; then
        PYTHON_VERSION=$(python --version 2>&1 | awk '{print $2}')
        success "Python found: $PYTHON_VERSION"
        PYTHON_CMD="python"
    else
        error "Python 3 is required but not installed."
        exit 1
    fi
}

# Check for pip
check_pip() {
    info "Checking pip..."
    if $PYTHON_CMD -m pip --version &> /dev/null; then
        success "pip is available"
    else
        error "pip is not available. Please install pip."
        exit 1
    fi
}

# Upgrade pip
upgrade_pip() {
    info "Upgrading pip..."
    $PYTHON_CMD -m pip install --upgrade pip --break-system-packages 2>/dev/null || $PYTHON_CMD -m pip install --upgrade pip
    success "pip upgraded"
}

# Install exifblade
install_exifblade() {
    info "Installing ExifBlade..."
    $PYTHON_CMD -m pip install -e . --break-system-packages 2>/dev/null || $PYTHON_CMD -m pip install -e .
    success "ExifBlade installed"
}

# Print installation summary
print_summary() {
    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN}  ExifBlade Installation Complete!${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""
    echo "To get started:"
    echo ""
    echo -e "     ${BLUE}exifblade --menu${NC}  (Interactive mode)"
    echo -e "     ${BLUE}exifblade extract -f photo.jpg${NC}"
    echo ""
    echo "Or run the entry point directly:"
    echo -e "     ${BLUE}python main.py${NC}"
    echo ""
}

# Main installation
main() {
    print_banner
    check_python
    check_pip
    upgrade_pip
    install_exifblade
    print_summary
}

# Run installation
main
