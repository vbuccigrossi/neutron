#!/usr/bin/env bash
#
# Automates the setup of the Android SDK (command-line tools),
# creates an AVD, and configures environment variables for all terminals.
#
# Run this script from the same directory as the downloaded
# commandlinetools-linux-*-latest.zip file.

# --- Color Codes ---
GREEN="\e[32m"
RED="\e[31m"
YELLOW="\e[33m"
BLUE="\e[34m"
BOLD="\e[1m"
RESET="\e[0m"

# --- Helper Functions ---
function echo_info() {
  echo -e "${BLUE}[INFO]${RESET} $1"
}
function echo_success() {
  echo -e "${GREEN}[SUCCESS]${RESET} $1"
}
function echo_warning() {
  echo -e "${YELLOW}[WARNING]${RESET} $1"
}
function echo_error() {
  echo -e "${RED}[ERROR]${RESET} $1"
}

# --- Check for required files ---
ZIP_FILE="commandlinetools-linux-13114758_latest.zip"
if [[ ! -f "$ZIP_FILE" ]]; then
  echo_error "Missing $ZIP_FILE in the current directory. Please place the file here and rerun."
  exit 1
fi

# --- Check for unzip and install if missing ---
if ! command -v unzip &>/dev/null; then
  echo_info "unzip not found. Attempting to install..."
  if command -v apt-get &>/dev/null; then
    sudo apt-get update && sudo apt-get install -y unzip
  else
    echo_error "Cannot install unzip automatically. Please install manually and rerun."
    exit 1
  fi
fi

# --- Ensure Java is installed (sdkmanager often needs it) ---
if ! command -v java &>/dev/null; then
  echo_info "Java is not installed. Attempting to install default-jre..."
  if command -v apt-get &>/dev/null; then
    sudo apt-get update && sudo apt-get install -y default-jre
  else
    echo_error "Cannot install Java automatically. Please install manually and rerun."
    exit 1
  fi
fi

# --- Create the base SDK directory ---
ANDROID_SDK_ROOT="$HOME/Android"
mkdir -p "$ANDROID_SDK_ROOT"
if [[ $? -ne 0 ]]; then
  echo_error "Failed to create $ANDROID_SDK_ROOT. Check permissions and disk space."
  exit 1
fi
echo_info "Created/verified $ANDROID_SDK_ROOT directory."

# --- Unzip command-line tools ---
echo_info "Unzipping $ZIP_FILE..."
unzip -qo "$ZIP_FILE" -d "$ANDROID_SDK_ROOT"
if [[ $? -ne 0 ]]; then
  echo_error "Failed to unzip $ZIP_FILE."
  exit 1
fi

# The extracted folder is typically named 'cmdline-tools'
# We'll move its content into $ANDROID_SDK_ROOT/cmdline-tools/latest
# to match the standard layout.
mkdir -p "$ANDROID_SDK_ROOT/cmdline-tools/latest"
if [[ -d "$ANDROID_SDK_ROOT/cmdline-tools" ]]; then
  # Move everything from cmdline-tools/* into 'latest'
  echo_info "Organizing cmdline-tools folder structure..."
  mv "$ANDROID_SDK_ROOT/cmdline-tools"/* "$ANDROID_SDK_ROOT/cmdline-tools/latest" 2>/dev/null
fi

# --- Update environment variables in ~/.bashrc so they persist ---
BASHRC="$HOME/.bashrc"

# Add lines if they’re not already present
if ! grep -q 'export ANDROID_SDK_ROOT=' "$BASHRC"; then
  echo_info "Adding ANDROID_SDK_ROOT to $BASHRC..."
  echo "export ANDROID_SDK_ROOT=\"$ANDROID_SDK_ROOT\"" >> "$BASHRC"
fi

if ! grep -q 'PATH=.*cmdline-tools/latest/bin' "$BASHRC"; then
  echo_info "Adding Android tools to PATH in $BASHRC..."
  cat <<EOF >> "$BASHRC"

# Android SDK paths
export PATH="\$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:\$ANDROID_SDK_ROOT/platform-tools:\$ANDROID_SDK_ROOT/emulator:\$PATH"
EOF
fi

echo_info "Sourcing $BASHRC to apply environment variables..."
# shellcheck source=/dev/null
source "$BASHRC"

# Double-check that we can now call sdkmanager from the new path
if ! command -v sdkmanager &>/dev/null; then
  echo_error "sdkmanager not found on PATH even after updating. Check your shell environment."
  exit 1
fi

# --- Install required packages using sdkmanager ---
echo_info "Installing platform-tools, emulator, and system-images for Android 30..."

yes | sdkmanager --licenses &>/dev/null

PACKAGES=(
  "platform-tools"
  "emulator"
  "system-images;android-30;google_apis;x86_64"
)

for pkg in "${PACKAGES[@]}"; do
  echo_info "Installing package: $pkg"
  sdkmanager --install "$pkg" || {
    echo_error "Failed to install $pkg"
    exit 1
  }
done

# --- Create an AVD named test_avd ---
AVD_NAME="test_avd"
echo_info "Creating AVD named '$AVD_NAME'..."
avdmanager create avd -n "$AVD_NAME" \
  -k "system-images;android-30;google_apis;x86_64" \
  --device "pixel_2" \
  --sdcard 512M \
  --force

if [[ $? -ne 0 ]]; then
  echo_error "Failed to create AVD: $AVD_NAME"
  exit 1
fi

echo_success "AVD '$AVD_NAME' created successfully!"

# --- Final messages ---
cat <<DONE

${GREEN}[SETUP COMPLETE]${RESET}
--------------------------------------------------------
1. Close and re-open your terminal OR run:
   source "$HOME/.bashrc"
   to ensure your PATH is fully updated.

2. To verify, run:
   emulator -list-avds
   You should see "$AVD_NAME" in the list.

3. To launch the emulator:
   emulator -avd $AVD_NAME -writable-system

Enjoy your Android development environment!
--------------------------------------------------------
DONE

