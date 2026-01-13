"""
Dynamic Analysis Module for Neutron

Provides runtime analysis capabilities for Android APKs including:
- Android emulator management
- Frida instrumentation
- MITM proxy for network traffic analysis
- Runtime secret detection
- Behavioral analysis

Version: 2.0.0
Author: Neutron Team
"""

from neutron.dynamic.analyzer import DynamicAnalyzer
from neutron.dynamic.emulator import EmulatorManager
from neutron.dynamic.frida_hooks import FridaHooker
from neutron.dynamic.mitm_proxy import MITMProxyManager

__all__ = [
    "DynamicAnalyzer",
    "EmulatorManager",
    "FridaHooker",
    "MITMProxyManager",
]
