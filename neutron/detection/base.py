"""
Base classes for detection modules.

Provides standardized interface for vulnerability detection modules.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, List, Optional
from datetime import datetime


class Severity(str, Enum):
    """Vulnerability severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    def __lt__(self, other):
        """Compare severity levels."""
        if not isinstance(other, Severity):
            return NotImplemented
        order = [
            Severity.INFO,
            Severity.LOW,
            Severity.MEDIUM,
            Severity.HIGH,
            Severity.CRITICAL
        ]
        return order.index(self) < order.index(other)


@dataclass
class ModuleMetadata:
    """Metadata about a detection module."""
    name: str
    version: str
    author: str = "Neutron Team"
    description: str = ""
    category: str = "General"
    severity: Severity = Severity.MEDIUM
    enabled: bool = True
    tags: List[str] = field(default_factory=list)


@dataclass
class Finding:
    """Represents a security finding."""
    vulnerability: str
    severity: Severity
    message: str
    function: str
    address: str
    file: str
    line: Optional[int] = None
    context: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    confidence: float = 1.0  # 0.0 to 1.0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary."""
        return {
            "vulnerability": self.vulnerability,
            "severity": self.severity.value,
            "message": self.message,
            "function": self.function,
            "address": self.address,
            "file": self.file,
            "line": self.line,
            "context": self.context,
            "remediation": self.remediation,
            "references": self.references,
            "confidence": self.confidence,
            "timestamp": self.timestamp,
        }


class DetectionModule(ABC):
    """
    Base class for all detection modules.

    Subclasses must implement:
    - get_metadata(): Return module metadata
    - gather_constraints(): Add constraints to Z3 solver
    - check_feasibility(): Check constraints and return findings
    """

    def __init__(self):
        """Initialize detection module."""
        self.metadata = self.get_metadata()
        self._findings: List[Finding] = []

    @abstractmethod
    def get_metadata(self) -> ModuleMetadata:
        """
        Return module metadata.

        Returns:
            ModuleMetadata describing this module
        """
        pass

    @abstractmethod
    def gather_constraints(self, solver: Any, func_data: Dict, options: Dict):
        """
        Gather constraints for this vulnerability type.

        Args:
            solver: Z3 solver instance
            func_data: Function data from Ghidra
            options: Analysis options
        """
        pass

    @abstractmethod
    def check_feasibility(
        self,
        solver: Any,
        func_data: Dict,
        options: Dict
    ) -> List[Finding]:
        """
        Check if vulnerability is feasible and return findings.

        Args:
            solver: Z3 solver instance
            func_data: Function data from Ghidra
            options: Analysis options

        Returns:
            List of findings
        """
        pass

    def _get_context(self, func: Dict, addr: str, binary_path: str) -> Dict[str, Any]:
        """
        Gather call chain and disassembly context for a finding.

        Args:
            func: Function data
            addr: Address of finding
            binary_path: Path to binary

        Returns:
            Context dictionary with call chain and disassembly
        """
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        func_name = func.get("name", "unknown")

        # Build call chain
        call_chain = []
        vuln_call = None

        # Find the specific vulnerable call
        for call in calls:
            if call.get("address", "") == addr:
                vuln_call = call
                call_chain.append(
                    f"{call.get('target', 'unknown')} @ {call.get('address', 'N/A')}"
                )
                break

        # Approximate the call stack upward
        if vuln_call:
            call_chain.insert(0, f"{func_name} @ {func.get('address', 'N/A')}")

            # Find parent calls
            for call in calls:
                if (call.get("target", "") == func_name and
                    call.get("address", "") < addr):
                    call_chain.insert(
                        0,
                        f"{call.get('caller', 'main')} @ {call.get('address', 'N/A')}"
                    )
                    break

        # Get disassembly snippet (5 instructions before and after)
        disasm_snippet = []
        addr_idx = next(
            (i for i, instr in enumerate(disasm) if instr.get("address") == addr),
            -1
        )

        if addr_idx != -1:
            start = max(0, addr_idx - 5)
            end = min(len(disasm), addr_idx + 6)
            disasm_snippet = [
                f"{instr.get('address', 'N/A')}: {instr.get('instruction', 'N/A')}"
                for instr in disasm[start:end]
            ]

        return {
            "call_chain": call_chain[-5:],  # Last 5 for brevity
            "disassembly": disasm_snippet,
            "binary": binary_path
        }

    def create_finding(
        self,
        vulnerability: str,
        severity: Severity,
        message: str,
        function: str,
        address: str,
        file: str,
        **kwargs
    ) -> Finding:
        """
        Helper method to create a finding.

        Args:
            vulnerability: Vulnerability type
            severity: Severity level
            message: Description message
            function: Function name
            address: Memory address
            file: File path
            **kwargs: Additional finding attributes

        Returns:
            Finding object
        """
        return Finding(
            vulnerability=vulnerability,
            severity=severity,
            message=message,
            function=function,
            address=address,
            file=file,
            **kwargs
        )

    def is_enabled(self) -> bool:
        """Check if module is enabled."""
        return self.metadata.enabled

    def __repr__(self) -> str:
        """String representation of module."""
        return (
            f"<{self.__class__.__name__} "
            f"version={self.metadata.version} "
            f"enabled={self.metadata.enabled}>"
        )
