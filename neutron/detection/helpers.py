"""
Detection Helper Utilities

Provides reusable utilities for detection modules including:
- Confidence score calculation
- Context window analysis
- Pattern matching with whitelist/blacklist
- Common benign pattern detection
"""

import re
from typing import List, Dict, Set, Any, Optional, Tuple
from enum import Enum


class ConfidenceIndicator(Enum):
    """Indicators that adjust confidence scores."""
    USER_INPUT_DETECTED = ("user_input", +0.15)
    BOUNDS_CHECK_PRESENT = ("bounds_check", -0.20)
    SAFE_WRAPPER_USED = ("safe_wrapper", -0.25)
    HARDCODED_VALUES = ("hardcoded", -0.15)
    SANITIZATION_DETECTED = ("sanitization", -0.20)
    OUTPUT_TO_LOGS = ("output", +0.10)
    USED_IN_CRYPTO = ("crypto", +0.15)
    TAINT_CONFIRMED = ("taint", +0.20)
    MULTIPLE_INDICATORS = ("multiple", +0.10)
    ERROR_HANDLING_PRESENT = ("error_handling", -0.10)

    def __init__(self, key: str, adjustment: float):
        self.key = key
        self.adjustment = adjustment


class ConfidenceCalculator:
    """
    Calculate dynamic confidence scores based on context.

    Provides flexible confidence scoring that adjusts based on
    various indicators found during analysis.
    """

    def __init__(self, base_confidence: float = 0.70):
        """
        Initialize confidence calculator.

        Args:
            base_confidence: Starting confidence value (0.0-1.0)
        """
        self.base_confidence = base_confidence

    def calculate(
        self,
        indicators: List[ConfidenceIndicator],
        custom_adjustments: Optional[Dict[str, float]] = None
    ) -> float:
        """
        Calculate confidence with adjustments.

        Args:
            indicators: List of confidence indicators
            custom_adjustments: Optional custom adjustments dict

        Returns:
            Final confidence score (clamped to 0.1-0.99)
        """
        confidence = self.base_confidence

        # Apply indicator adjustments
        for indicator in indicators:
            confidence += indicator.adjustment

        # Apply custom adjustments
        if custom_adjustments:
            for key, value in custom_adjustments.items():
                confidence += value

        # Clamp to valid range
        return max(0.1, min(0.99, confidence))


class ContextAnalyzer:
    """
    Analyze code context around potential vulnerabilities.

    Examines disassembly/p-code within a window to detect:
    - Bounds checking
    - Input sanitization
    - Error handling
    - Variable sources (user input, malloc, etc.)
    """

    # Common bounds checking patterns
    BOUNDS_CHECK_PATTERNS = [
        r"\bCMP\b",  # Compare
        r"\bTEST\b",  # Test
        r"\bJLE\b", r"\bJGE\b",  # Jump if less/greater or equal
        r"\bJB\b", r"\bJA\b",  # Jump if below/above
        r"\bJBE\b", r"\bJAE\b",  # Jump if below/above or equal
        r"\bUCOMISS\b", r"\bUCOMISD\b",  # Floating point compare
    ]

    # Input validation/sanitization patterns
    SANITIZATION_PATTERNS = [
        r"\bvalidate\b",
        r"\bsanitize\b",
        r"\bcheck\b",
        r"\bverify\b",
        r"\bfilter\b",
    ]

    # Error handling patterns
    ERROR_HANDLING_PATTERNS = [
        r"\bJE\b", r"\bJNE\b",  # Conditional jumps
        r"\bCALL.*error\b",
        r"\bCALL.*abort\b",
        r"\bCALL.*exit\b",
        r"\bRET\b.*0x[0-9a-fA-F]+",  # Early return with error code
    ]

    # User input sources
    USER_INPUT_SOURCES = {
        "read", "recv", "recvfrom", "recvmsg",
        "fread", "fgets", "gets",
        "scanf", "fscanf", "sscanf",
        "__isoc99_scanf", "__isoc99_fscanf",
        "getline", "getdelim",
        "getenv",  # Environment variables
    }

    # Safe allocation/wrapper functions
    SAFE_WRAPPERS = {
        "strlcpy", "strlcat",  # BSD safe string functions
        "strncpy_s", "strncat_s",  # Microsoft safe CRT
        "checked_", "safe_",  # Common safe wrapper prefixes
    }

    def __init__(self, window_size: int = 10):
        """
        Initialize context analyzer.

        Args:
            window_size: Number of instructions to analyze before/after target
        """
        self.window_size = window_size

    def analyze_context(
        self,
        disasm: List[Dict[str, Any]],
        target_index: int
    ) -> Dict[str, Any]:
        """
        Analyze code context around target instruction.

        Args:
            disasm: List of disassembly dictionaries
            target_index: Index of target instruction

        Returns:
            Dictionary with context information
        """
        context = {
            "has_bounds_check": False,
            "has_sanitization": False,
            "has_error_handling": False,
            "input_source": None,
            "uses_safe_wrapper": False,
            "indicators": [],
        }

        start = max(0, target_index - self.window_size)
        end = min(len(disasm), target_index + self.window_size)

        for i in range(start, end):
            instr = disasm[i].get("instruction", "").upper()

            # Check for bounds validation
            if not context["has_bounds_check"]:
                for pattern in self.BOUNDS_CHECK_PATTERNS:
                    if re.search(pattern, instr):
                        context["has_bounds_check"] = True
                        context["indicators"].append(ConfidenceIndicator.BOUNDS_CHECK_PRESENT)
                        break

            # Check for sanitization
            if not context["has_sanitization"]:
                for pattern in self.SANITIZATION_PATTERNS:
                    if re.search(pattern, instr, re.IGNORECASE):
                        context["has_sanitization"] = True
                        context["indicators"].append(ConfidenceIndicator.SANITIZATION_DETECTED)
                        break

            # Check for error handling
            if not context["has_error_handling"] and i < target_index:
                for pattern in self.ERROR_HANDLING_PATTERNS:
                    if re.search(pattern, instr):
                        context["has_error_handling"] = True
                        context["indicators"].append(ConfidenceIndicator.ERROR_HANDLING_PRESENT)
                        break

            # Check for user input sources
            if context["input_source"] is None:
                for source in self.USER_INPUT_SOURCES:
                    if source.upper() in instr:
                        context["input_source"] = "user_controlled"
                        context["indicators"].append(ConfidenceIndicator.USER_INPUT_DETECTED)
                        break

            # Check for safe wrappers
            if not context["uses_safe_wrapper"]:
                for wrapper in self.SAFE_WRAPPERS:
                    if wrapper.upper() in instr:
                        context["uses_safe_wrapper"] = True
                        context["indicators"].append(ConfidenceIndicator.SAFE_WRAPPER_USED)
                        break

        return context


class PatternMatcher:
    """
    Enhanced pattern matching with positive and negative patterns.

    Supports whitelisting (known safe patterns) and blacklisting
    (vulnerability patterns).
    """

    def __init__(self):
        """Initialize pattern matcher."""
        self.positive_patterns: List[Tuple[re.Pattern, str]] = []
        self.negative_patterns: List[Tuple[re.Pattern, str]] = []

    def add_positive_pattern(self, pattern: str, description: str = ""):
        """
        Add vulnerability pattern (blacklist).

        Args:
            pattern: Regex pattern to match
            description: Description of what this pattern detects
        """
        self.positive_patterns.append((re.compile(pattern), description))

    def add_negative_pattern(self, pattern: str, description: str = ""):
        """
        Add safe pattern (whitelist).

        Args:
            pattern: Regex pattern to ignore
            description: Description of why this is safe
        """
        self.negative_patterns.append((re.compile(pattern), description))

    def matches(self, text: str) -> Tuple[bool, Optional[str]]:
        """
        Check if text matches patterns.

        Args:
            text: Text to check

        Returns:
            Tuple of (matches, reason)
            - (False, reason) if matches negative pattern (safe)
            - (True, reason) if matches positive pattern (vulnerable)
            - (False, None) if no match
        """
        # First check negative patterns (whitelist - known safe)
        for neg_pattern, reason in self.negative_patterns:
            if neg_pattern.search(text):
                return (False, f"Safe pattern: {reason}")

        # Then check positive patterns (blacklist - vulnerabilities)
        for pos_pattern, reason in self.positive_patterns:
            if pos_pattern.search(text):
                return (True, f"Vulnerability pattern: {reason}")

        return (False, None)


class BenignPatternDetector:
    """
    Detect common benign patterns that cause false positives.

    Maintains sets of known benign strings, compiler artifacts,
    library code, and safe patterns.
    """

    # Common benign strings
    BENIGN_STRINGS = {
        # Format specifiers
        "%s", "%d", "%x", "%p", "%f", "%ld", "%lld",

        # Common literals
        "true", "false", "null", "nil", "none", "undefined",

        # Common words
        "test", "temp", "tmp", "debug", "info", "error",
        "input", "output", "buffer", "data", "result",
    }

    # Compiler artifact patterns
    COMPILER_PATTERNS = [
        r"^\.rodata$", r"^\.data$", r"^\.bss$", r"^\.text$",
        r"^__\w+_(start|end)$",
        r"^_GLOBAL_OFFSET_TABLE_$",
        r"^__stack_chk_",
        r"^__init_array_", r"^__fini_array_",
    ]

    # Library patterns
    LIBRARY_PATTERNS = [
        r"^std::",  # C++ standard library
        r"^java\.", r"^javax\.",  # Java
        r"^android\.", r"^androidx\.",  # Android
        r"^com\.google\.", r"^com\.android\.",
        r"^lib(c|m|dl|pthread)",  # Common system libraries
    ]

    def is_benign(self, s: str) -> Tuple[bool, Optional[str]]:
        """
        Check if string is benign.

        Args:
            s: String to check

        Returns:
            Tuple of (is_benign, reason)
        """
        # Check exact matches
        if s in self.BENIGN_STRINGS:
            return (True, "Common benign string")

        # Check compiler patterns
        for pattern in self.COMPILER_PATTERNS:
            if re.match(pattern, s):
                return (True, "Compiler artifact")

        # Check library patterns
        for pattern in self.LIBRARY_PATTERNS:
            if re.match(pattern, s, re.IGNORECASE):
                return (True, "Library code")

        # Check for mostly format specifiers
        if s.count('%') > len(s) / 4:
            return (True, "Format string")

        # Check for path-like strings
        if s.count('/') > 2 or s.count('\\') > 2:
            return (True, "File path")

        # Check for only digits
        if re.match(r'^\d+$', s):
            return (True, "Numeric constant")

        return (False, None)


# Convenience functions

def calculate_confidence(
    base: float,
    indicators: List[ConfidenceIndicator],
    **custom_adjustments
) -> float:
    """
    Quick confidence calculation.

    Args:
        base: Base confidence value
        indicators: List of confidence indicators
        **custom_adjustments: Additional named adjustments

    Returns:
        Final confidence score
    """
    calc = ConfidenceCalculator(base)
    return calc.calculate(indicators, custom_adjustments)


def analyze_context(
    disasm: List[Dict[str, Any]],
    target_index: int,
    window_size: int = 10
) -> Dict[str, Any]:
    """
    Quick context analysis.

    Args:
        disasm: Disassembly list
        target_index: Target instruction index
        window_size: Analysis window size

    Returns:
        Context dictionary
    """
    analyzer = ContextAnalyzer(window_size)
    return analyzer.analyze_context(disasm, target_index)
