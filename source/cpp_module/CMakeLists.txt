cmake_minimum_required(VERSION 3.10)
project(Neutron)

# Find dependencies
find_package(LLVM REQUIRED CONFIG)
find_package(Clang REQUIRED CONFIG)
find_package(Z3 REQUIRED)
find_package(Python3 COMPONENTS Interpreter Development REQUIRED)
find_package(pybind11 REQUIRED)

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${LLVM_INCLUDE_DIRS}
    ${CLANG_INCLUDE_DIRS}
    ${Z3_INCLUDE_DIRS}
    ${Python3_INCLUDE_DIRS}
    ${pybind11_INCLUDE_DIRS}
)

# Add LLVM definitions
add_definitions(${LLVM_DEFINITIONS})

# Source files
set(SOURCES
    src/NeutronBridge.cpp
    src/NeutronDataflow.cpp
    src/NeutronSymbolic.cpp
    src/NeutronLogger.cpp
    src/pybind_module.cpp
)

# Create shared library
add_library(neutron MODULE ${SOURCES})

# Link libraries explicitly
target_link_libraries(neutron PRIVATE
    pybind11::module
    ${Z3_LIBRARIES}
    ${Python3_LIBRARIES}
    clangAST
    clangBasic
    clangFrontend
    clangTooling
    LLVMCore
    LLVMSupport
)

# Set output properties
set_target_properties(neutron PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
    PREFIX ""  # Remove 'lib' prefix for Python
    SUFFIX ".so"  # Ensure .so extension
)

# Ensure C++17
target_compile_features(neutron PRIVATE cxx_std_17)

# Optional: Set RPATH to avoid runtime library issues
set_target_properties(neutron PROPERTIES
    INSTALL_RPATH "${LLVM_LIBRARY_DIRS}"
    BUILD_WITH_INSTALL_RPATH TRUE
)
