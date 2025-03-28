# Neutron
A source code and binary analysis toolkit to identify potentially exploitable vulnerabilities in C/C++ code and binaries. Work in progress.

## Setup
- Requires: Python 3.9+, LLVM 18, Ghidra
- OS: Linux/Unix
- Install dependencies: `pip install -r requirements.txt`


Setup:

sudo apt install unzip apktool
sudo apt install dex2jar

sudo apt update
sudo apt-get install -y wget lsb-release gnupg
sudo apt install clang-format
sudo apt install clang-18 libclang-18-dev python3-pip

pip install libclang
echo "libclang" >> requirements.txt
echo "ghidra_bridge" >> requirements.txt

requirements:
libclang
ghidra_bridge
graphviz
rich
pybind11
z3-solver

# For building the C++ lib
sudo apt-get install cmake libclang-dev z3 libz3-dev python3-dev


Ghidra setup:

wget https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_11.3.1_build/ghidra_11.3.1_PUBLIC_20250219.zip
sudo mkdir -p /opt/ghidra
sudo unzip ghidra_11.x_PUBLIC_*.zip -d /opt/ghidra
