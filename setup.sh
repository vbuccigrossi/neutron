#!/usr/bin/env bash

################################################################################
# Neutron Security Scanner - Automated Setup Script
#
# This script will:
# 1. Check system requirements
# 2. Install Python dependencies
# 3. Verify Ghidra installation
# 4. Install Android analysis tools (optional)
# 5. Configure the CLI
# 6. Run verification tests
#
# Usage: ./setup.sh [options]
# Options:
#   --skip-android    Skip Android tools installation
#   --skip-verify     Skip verification tests
#   --help            Show this help message
################################################################################

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Configuration
SKIP_ANDROID=false
SKIP_VERIFY=false
PYTHON_MIN_VERSION="3.8"
GHIDRA_MIN_VERSION="11.0"

################################################################################
# Helper Functions
################################################################################

print_banner() {
    echo -e "${CYAN}"
    echo "╔═══════════════════════════════════════════════════════════╗"
    echo "║                                                           ║"
    echo "║        ⚡ Neutron Security Scanner Setup ⚡              ║"
    echo "║                                                           ║"
    echo "║     Advanced Static Analysis for Binary & Mobile         ║"
    echo "║                                                           ║"
    echo "╚═══════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

print_step() {
    echo -e "\n${BLUE}▶ $1${NC}"
}

print_success() {
    echo -e "${GREEN}✓ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠ $1${NC}"
}

print_error() {
    echo -e "${RED}✗ $1${NC}"
}

print_info() {
    echo -e "${CYAN}ℹ $1${NC}"
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

version_ge() {
    printf '%s\n%s\n' "$2" "$1" | sort -V -C
}

################################################################################
# Argument Parsing
################################################################################

parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            --skip-android)
                SKIP_ANDROID=true
                shift
                ;;
            --skip-verify)
                SKIP_VERIFY=true
                shift
                ;;
            --help|-h)
                echo "Neutron Security Scanner Setup Script"
                echo ""
                echo "Usage: $0 [options]"
                echo ""
                echo "Options:"
                echo "  --skip-android    Skip Android tools installation"
                echo "  --skip-verify     Skip verification tests"
                echo "  --help, -h        Show this help message"
                exit 0
                ;;
            *)
                print_error "Unknown option: $1"
                echo "Use --help for usage information"
                exit 1
                ;;
        esac
    done
}

################################################################################
# Requirement Checks
################################################################################

check_system() {
    print_step "Checking system requirements..."

    # Check OS
    OS="$(uname -s)"
    case "${OS}" in
        Linux*)     PLATFORM=Linux;;
        Darwin*)    PLATFORM=Mac;;
        *)          PLATFORM="UNKNOWN:${OS}"
    esac
    print_success "Platform: $PLATFORM"

    # Check architecture
    ARCH="$(uname -m)"
    print_success "Architecture: $ARCH"

    # Check available memory
    if [[ "$PLATFORM" == "Linux" ]]; then
        MEM_GB=$(free -g | awk '/^Mem:/{print $2}')
        if [[ $MEM_GB -lt 4 ]]; then
            print_warning "Less than 4GB RAM detected. Neutron may run slowly."
        else
            print_success "RAM: ${MEM_GB}GB"
        fi
    fi

    # Check disk space
    DISK_GB=$(df -BG . | awk 'NR==2 {print $4}' | sed 's/G//')
    if [[ $DISK_GB -lt 10 ]]; then
        print_warning "Less than 10GB disk space available"
    else
        print_success "Disk space: ${DISK_GB}GB available"
    fi
}

check_python() {
    print_step "Checking Python installation..."

    if ! command_exists python3; then
        print_error "Python 3 not found"
        print_info "Install Python 3.8+ from: https://www.python.org/"
        exit 1
    fi

    PYTHON_VERSION=$(python3 --version | awk '{print $2}')
    print_success "Python version: $PYTHON_VERSION"

    if ! version_ge "$PYTHON_VERSION" "$PYTHON_MIN_VERSION"; then
        print_error "Python $PYTHON_MIN_VERSION or higher required (found $PYTHON_VERSION)"
        exit 1
    fi

    # Check pip
    if ! command_exists pip3 && ! command_exists pip; then
        print_error "pip not found"
        print_info "Install pip: python3 -m ensurepip --upgrade"
        exit 1
    fi
    print_success "pip is available"
}

check_ghidra() {
    print_step "Checking Ghidra installation..."

    # Check if analyzeHeadless is in PATH
    if command_exists analyzeHeadless; then
        print_success "Ghidra found in PATH"
        return 0
    fi

    # Check common installation paths
    GHIDRA_PATHS=(
        "/opt/ghidra"
        "/usr/local/ghidra"
        "$HOME/ghidra"
        "/Applications/ghidra"
    )

    GHIDRA_FOUND=false
    for path in "${GHIDRA_PATHS[@]}"; do
        if [[ -d "$path" ]]; then
            # Find analyzeHeadless
            ANALYZE_HEADLESS=$(find "$path" -name "analyzeHeadless" 2>/dev/null | head -1)
            if [[ -n "$ANALYZE_HEADLESS" ]]; then
                print_success "Ghidra found at: $path"
                GHIDRA_PATH="$ANALYZE_HEADLESS"
                GHIDRA_FOUND=true
                break
            fi
        fi
    done

    if [[ "$GHIDRA_FOUND" == false ]]; then
        print_warning "Ghidra not found in common locations"
        print_info "Please install Ghidra from: https://ghidra-sre.org/"
        print_info "Or specify path in decompile.py"
        read -p "Continue anyway? (y/N) " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            exit 1
        fi
    fi
}

################################################################################
# Installation Functions
################################################################################

install_python_deps() {
    print_step "Installing Python dependencies..."

    if [[ ! -f "requirements.txt" ]]; then
        print_error "requirements.txt not found"
        print_info "Make sure you're in the Neutron directory"
        exit 1
    fi

    print_info "This may take a few minutes..."

    if pip3 install -r requirements.txt; then
        print_success "Python dependencies installed"
    else
        print_error "Failed to install Python dependencies"
        exit 1
    fi
}

install_neutron_cli() {
    print_step "Installing Neutron CLI..."

    if pip3 install -e .; then
        print_success "Neutron CLI installed"
        print_info "Command 'neutron' is now available"
    else
        print_warning "Failed to install Neutron CLI globally"
        print_info "You can still use: ./neutron-cli"
    fi

    # Make neutron-cli executable
    chmod +x neutron-cli
    print_success "neutron-cli is executable"
}

install_android_tools() {
    if [[ "$SKIP_ANDROID" == true ]]; then
        print_info "Skipping Android tools installation (--skip-android)"
        return 0
    fi

    print_step "Installing Android analysis tools..."

    # Check for apktool
    if command_exists apktool; then
        print_success "apktool already installed"
    else
        print_info "Installing apktool..."

        if [[ "$PLATFORM" == "Linux" ]]; then
            # Try apt first
            if command_exists apt-get; then
                if sudo apt-get install -y apktool 2>/dev/null; then
                    print_success "apktool installed via apt"
                else
                    install_apktool_manual
                fi
            else
                install_apktool_manual
            fi
        elif [[ "$PLATFORM" == "Mac" ]]; then
            if command_exists brew; then
                if brew install apktool; then
                    print_success "apktool installed via brew"
                else
                    install_apktool_manual
                fi
            else
                install_apktool_manual
            fi
        else
            install_apktool_manual
        fi
    fi

    # Check for unzip
    if command_exists unzip; then
        print_success "unzip already installed"
    else
        print_info "Installing unzip..."
        if [[ "$PLATFORM" == "Linux" ]] && command_exists apt-get; then
            sudo apt-get install -y unzip
        elif [[ "$PLATFORM" == "Mac" ]] && command_exists brew; then
            brew install unzip
        fi
    fi
}

install_apktool_manual() {
    print_info "Installing apktool manually..."

    APKTOOL_VERSION="2.9.0"
    APKTOOL_URL="https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar"

    # Download to temp directory
    TMP_DIR=$(mktemp -d)
    cd "$TMP_DIR"

    if curl -L "$APKTOOL_URL" -o apktool.jar; then
        # Create wrapper script
        cat > apktool << 'EOF'
#!/bin/bash
java -jar /usr/local/bin/apktool.jar "$@"
EOF
        chmod +x apktool

        # Install
        sudo mv apktool.jar /usr/local/bin/apktool.jar
        sudo mv apktool /usr/local/bin/apktool

        cd - > /dev/null
        rm -rf "$TMP_DIR"

        print_success "apktool installed manually"
    else
        print_warning "Failed to download apktool"
        print_info "Download manually from: https://apktool.org/"
        cd - > /dev/null
        rm -rf "$TMP_DIR"
    fi
}

################################################################################
# Configuration
################################################################################

configure_ghidra() {
    print_step "Configuring Ghidra path..."

    if [[ -z "$GHIDRA_PATH" ]]; then
        print_info "Ghidra path not set, using default"
        return 0
    fi

    # Update decompile.py with correct path
    if [[ -f "decompile.py" ]]; then
        # Create backup
        cp decompile.py decompile.py.backup

        # Update GHIDRA_PATH
        sed -i.bak "s|GHIDRA_PATH = .*|GHIDRA_PATH = \"$GHIDRA_PATH\"|" decompile.py

        print_success "Ghidra path configured in decompile.py"
    else
        print_warning "decompile.py not found, skipping configuration"
    fi
}

create_session_directory() {
    print_step "Creating session directory..."

    SESSION_DIR="$HOME/.neutron/sessions"
    mkdir -p "$SESSION_DIR"
    print_success "Session directory: $SESSION_DIR"
}

################################################################################
# Verification
################################################################################

run_verification() {
    if [[ "$SKIP_VERIFY" == true ]]; then
        print_info "Skipping verification tests (--skip-verify)"
        return 0
    fi

    print_step "Running verification tests..."

    # Test 1: CLI loads
    print_info "Testing CLI..."
    if ./neutron-cli --version > /dev/null 2>&1; then
        print_success "CLI loads successfully"
    else
        print_error "CLI failed to load"
        return 1
    fi

    # Test 2: Dependencies check
    print_info "Testing dependencies..."
    if ./neutron-cli utils check-deps > /dev/null 2>&1; then
        print_success "Dependencies check passed"
    else
        print_warning "Some dependencies missing (run 'neutron utils check-deps' for details)"
    fi

    # Test 3: Compilation check
    print_info "Testing module compilation..."
    if python3 -m py_compile cli/**/*.py 2>/dev/null; then
        print_success "All modules compile successfully"
    else
        print_warning "Some modules have syntax errors"
    fi

    # Test 4: Help system
    print_info "Testing help system..."
    if ./neutron-cli --help > /dev/null 2>&1; then
        print_success "Help system works"
    else
        print_warning "Help system has issues"
    fi

    print_success "Verification complete!"
}

################################################################################
# Post-Installation
################################################################################

show_next_steps() {
    echo ""
    echo -e "${GREEN}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║                                                           ║${NC}"
    echo -e "${GREEN}║              🎉 Setup Complete! 🎉                       ║${NC}"
    echo -e "${GREEN}║                                                           ║${NC}"
    echo -e "${GREEN}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "${CYAN}Next Steps:${NC}"
    echo ""
    echo "  1. Run a test scan:"
    echo -e "     ${YELLOW}./neutron-cli scan binary /bin/ls${NC}"
    echo ""
    echo "  2. Try APK analysis:"
    echo -e "     ${YELLOW}./neutron-cli scan apk app.apk${NC}"
    echo ""
    echo "  3. Read the documentation:"
    echo -e "     ${YELLOW}cat USER_GUIDE.md${NC}"
    echo ""
    echo "  4. Check dependencies:"
    echo -e "     ${YELLOW}./neutron-cli utils check-deps${NC}"
    echo ""
    echo -e "${CYAN}Quick Reference:${NC}"
    echo ""
    echo "  • Scan binary:     neutron scan binary <path>"
    echo "  • Scan APK:        neutron scan apk <path>"
    echo "  • View results:    neutron results show"
    echo "  • Export HTML:     neutron results export html -o report.html"
    echo "  • Get help:        neutron --help"
    echo ""
    echo -e "${CYAN}Documentation:${NC}"
    echo ""
    echo "  • User Guide:      USER_GUIDE.md"
    echo "  • Quick Start:     CLI_QUICKSTART.md"
    echo "  • Full Docs:       CLI_UNIFIED_COMPLETE.md"
    echo ""
    echo -e "${GREEN}Happy Scanning! 🔒${NC}"
    echo ""
}

show_errors() {
    echo ""
    echo -e "${RED}╔═══════════════════════════════════════════════════════════╗${NC}"
    echo -e "${RED}║                                                           ║${NC}"
    echo -e "${RED}║              ⚠️  Setup Failed ⚠️                         ║${NC}"
    echo -e "${RED}║                                                           ║${NC}"
    echo -e "${RED}╚═══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "${YELLOW}Troubleshooting:${NC}"
    echo ""
    echo "  1. Check system requirements:"
    echo "     • Python 3.8+"
    echo "     • Ghidra 11.0+"
    echo "     • 4GB RAM minimum"
    echo "     • 10GB disk space"
    echo ""
    echo "  2. Review error messages above"
    echo ""
    echo "  3. Run diagnostic:"
    echo -e "     ${YELLOW}./neutron-cli utils doctor${NC}"
    echo ""
    echo "  4. Check documentation:"
    echo -e "     ${YELLOW}cat USER_GUIDE.md${NC}"
    echo ""
    echo "  5. Report issues:"
    echo "     https://github.com/yourusername/neutron/issues"
    echo ""
}

################################################################################
# Main Installation Flow
################################################################################

main() {
    print_banner

    # Parse arguments
    parse_args "$@"

    # System checks
    check_system
    check_python
    check_ghidra

    # Installation
    install_python_deps
    install_neutron_cli
    install_android_tools

    # Configuration
    configure_ghidra
    create_session_directory

    # Verification
    run_verification

    # Done!
    show_next_steps
}

################################################################################
# Error Handler
################################################################################

trap 'show_errors' ERR

################################################################################
# Execute
################################################################################

main "$@"
