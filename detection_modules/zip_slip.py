"""
ZIP Slip (Path Traversal via Archive Extraction) Detector

Detects ZIP Slip vulnerabilities including:
- Unsafe archive extraction (ZIP, TAR, GZ)
- Path traversal via archive entries
- Missing filename validation
- Symbolic link attacks
- Directory traversal during extraction

CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
OWASP Top 10: A01:2021 - Broken Access Control
"""

import logging
import re
from typing import Dict, List, Any, Optional, Set, Tuple
from z3 import *

from helpers.confidence import ConfidenceCalculator, ConfidenceIndicator
from helpers.context import ContextAnalyzer
from helpers.pattern import PatternMatcher
from .base_detector import DetectionModule

logger = logging.getLogger(__name__)


class ZipSlipDetector(DetectionModule):
    """Detector for ZIP Slip path traversal vulnerabilities."""

    # Archive extraction functions
    EXTRACT_FUNCTIONS = {
        # ZIP
        "extractall", "extract", "unzip", "ZipFile.extract",
        "unzipFile", "ZipInputStream", "ZipEntry.getName",
        # TAR
        "tarfile.extractall", "TarFile.extract", "tar.extract",
        # General
        "decompress", "unpack", "expandArchive"
    }

    # Path validation functions
    VALIDATION_FUNCTIONS = {
        "realpath", "normpath", "abspath", "resolve",
        "startswith", "contains", "validate_path",
        "is_safe_path", "sanitize_path"
    }

    # Path traversal patterns
    TRAVERSAL_PATTERNS = [
        r"\.\./", r"\.\.\\", r"\.\.%2F", r"\.\.%5C",
        r"/\.\./", r"\\\.\.\\"
    ]

    # Symlink functions
    SYMLINK_FUNCTIONS = {
        "symlink", "link", "createSymlink", "isSymbolicLink"
    }

    def __init__(self):
        """Initialize ZIP Slip detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.75)
        self.context_analyzer = ContextAnalyzer(window_size=25)
        self.pattern_matcher = PatternMatcher()

        for pattern in self.TRAVERSAL_PATTERNS:
            self.pattern_matcher.add_positive_pattern(pattern, "Path traversal")

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """Gather constraints for ZIP Slip detection."""
        if not disasm or not calls:
            return

        self._detect_unsafe_extraction(solver, disasm, calls, strings)
        self._detect_traversal_patterns(solver, strings)
        self._detect_missing_symlink_check(solver, disasm, calls, strings)

    def _detect_unsafe_extraction(self, solver, disasm: List[Dict],
                                  calls: List[Dict], strings: List[str]) -> None:
        """Detect unsafe archive extraction."""
        call_map = {call["address"]: call for call in calls}

        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address")

            is_extract = any(func in target for func in self.EXTRACT_FUNCTIONS)
            if not is_extract:
                continue

            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)
            if call_idx == -1:
                continue

            has_validation = False
            lookback = 30

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                if instr.get("address") in call_map:
                    prev_call = call_map[instr.get("address")]
                    prev_target = prev_call.get("target", "")

                    if any(valid in prev_target for valid in self.VALIDATION_FUNCTIONS):
                        has_validation = True
                        break

            if not has_validation:
                vuln_var = Bool(f"zipslip_unsafe_{call_addr:x}")
                solver.add(vuln_var == True)

    def _detect_traversal_patterns(self, solver, strings: List[str]) -> None:
        """Detect path traversal patterns."""
        for string in strings:
            matches = self.pattern_matcher.match(string)
            if matches:
                vuln_var = Bool(f"zipslip_pattern_{hash(string)}")
                solver.add(vuln_var == True)

    def _detect_missing_symlink_check(self, solver, disasm: List[Dict],
                                     calls: List[Dict], strings: List[str]) -> None:
        """Detect missing symlink validation."""
        for call in calls:
            target = call.get("target", "")
            call_addr = call.get("address")

            is_extract = any(func in target for func in self.EXTRACT_FUNCTIONS)
            if not is_extract:
                continue

            # Check for symlink validation
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)
            if call_idx == -1:
                continue

            has_symlink_check = False
            for j in range(call_idx, min(call_idx + 20, len(disasm))):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()

                if "symlink" in operands or "link" in operands:
                    has_symlink_check = True
                    break

            if not has_symlink_check:
                vuln_var = Bool(f"zipslip_no_symlink_check_{call_addr:x}")
                solver.add(vuln_var == True)

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """Check feasibility and generate findings."""
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "zipslip_unsafe_" in decl_str:
                findings.extend(self._create_unsafe_finding(decl_str, disasm, calls))
            elif "zipslip_pattern_" in decl_str:
                findings.extend(self._create_pattern_finding(decl_str, strings))
            elif "zipslip_no_symlink_check_" in decl_str:
                findings.extend(self._create_symlink_finding(decl_str, disasm, calls))

        return findings

    def _create_unsafe_finding(self, decl_str: str, disasm: List[Dict],
                              calls: List[Dict]) -> List[Dict]:
        """Create finding for unsafe extraction."""
        findings = []
        match = re.search(r"zipslip_unsafe_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.MULTIPLE_INDICATORS
        ])

        findings.append({
            "type": "zip_slip",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"Unsafe archive extraction in '{call.get('target', 'unknown') if call else 'unknown'}'",
            "cwe": "CWE-22",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "ZIP Slip path traversal",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Archive extraction without path validation"
            },
            "remediation": self._get_remediation("unsafe")
        })

        return findings

    def _create_pattern_finding(self, decl_str: str, strings: List[str]) -> List[Dict]:
        """Create finding for traversal pattern."""
        findings = []

        for string in strings:
            if str(hash(string)) in decl_str:
                confidence = self.confidence_calc.calculate([
                    ConfidenceIndicator.TAINT_CONFIRMED
                ])

                findings.append({
                    "type": "zip_slip",
                    "severity": "MEDIUM",
                    "confidence": confidence,
                    "description": "Path traversal pattern detected",
                    "cwe": "CWE-22",
                    "owasp": "A01:2021",
                    "details": {
                        "vulnerability": "Path traversal pattern",
                        "pattern": string[:100],
                        "issue": "String contains ../ or ..\\ sequences"
                    },
                    "remediation": self._get_remediation("pattern")
                })
                break

        return findings

    def _create_symlink_finding(self, decl_str: str, disasm: List[Dict],
                                calls: List[Dict]) -> List[Dict]:
        """Create finding for missing symlink check."""
        findings = []
        match = re.search(r"zipslip_no_symlink_check_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.SANITIZATION_PRESENT
        ])

        findings.append({
            "type": "zip_slip",
            "severity": "MEDIUM",
            "confidence": confidence,
            "address": addr,
            "description": "Archive extraction without symlink validation",
            "cwe": "CWE-22",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Missing symlink check",
                "function": call.get("target", "unknown") if call else "unknown",
                "issue": "Symbolic links in archives not validated"
            },
            "remediation": self._get_remediation("symlink")
        })

        return findings

    def _get_remediation(self, vuln_type: str) -> Dict[str, str]:
        """Get remediation guidance."""
        remediation = {
            "unsafe": {
                "summary": "Validate extracted file paths",
                "steps": [
                    "1. Get canonical path of extraction destination",
                    "2. Validate each entry path is within destination",
                    "3. Reject paths with .. components",
                    "4. Check for symlink attacks"
                ],
                "code_example": """
// BAD: Unsafe extraction
zipFile.extractall('/safe/dir')  // No validation!

// GOOD: Validate each entry (Python)
import zipfile
import os

def safe_extract(zip_path, extract_to):
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            # Get absolute path
            member_path = os.path.join(extract_to, member)
            target_path = os.path.realpath(member_path)
            extract_root = os.path.realpath(extract_to)

            # Validate within extract directory
            if not target_path.startswith(extract_root):
                raise Exception(f'Path traversal attempt: {member}')

            # Validate no .. components
            if '..' in member:
                raise Exception(f'Invalid path: {member}')

            zf.extract(member, extract_to)

// GOOD: Java validation
ZipInputStream zis = new ZipInputStream(new FileInputStream(zipFile));
ZipEntry entry;
File destDir = new File(outputDir);
String destDirPath = destDir.getCanonicalPath();

while ((entry = zis.getNextEntry()) != null) {
    File destFile = new File(destDir, entry.getName());
    String destFilePath = destFile.getCanonicalPath();

    if (!destFilePath.startsWith(destDirPath + File.separator)) {
        throw new IOException("Entry outside target dir: " + entry.getName());
    }

    // Extract file
}
"""
            },
            "pattern": {
                "summary": "Reject paths with traversal sequences",
                "steps": [
                    "1. Check for ../ or ..\\ in paths",
                    "2. Normalize paths before use",
                    "3. Use path.join() safely",
                    "4. Validate against whitelist"
                ],
                "code_example": """
// Validation function
function isSafePath(basePath, filePath) {
    const path = require('path');

    // Normalize and resolve
    const resolvedBase = path.resolve(basePath);
    const resolvedPath = path.resolve(basePath, filePath);

    // Check if still within base
    return resolvedPath.startsWith(resolvedBase);
}

// Usage
if (!isSafePath('/safe/dir', entryName)) {
    throw new Error('Path traversal detected');
}
"""
            },
            "symlink": {
                "summary": "Validate symbolic links in archives",
                "steps": [
                    "1. Check if entry is a symlink",
                    "2. Resolve symlink target",
                    "3. Validate target is within extraction directory",
                    "4. Reject absolute symlinks"
                ],
                "code_example": """
// Check for symlinks (Python)
import tarfile

def safe_extract_tar(tar_path, extract_to):
    with tarfile.open(tar_path) as tar:
        for member in tar.getmembers():
            # Check for symlinks
            if member.issym() or member.islnk():
                # Validate link target
                link_target = member.linkname

                if os.path.isabs(link_target):
                    raise Exception(f'Absolute symlink: {member.name}')

                if '..' in link_target:
                    raise Exception(f'Traversal in symlink: {member.name}')

            tar.extract(member, extract_to)
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Validate all archive entry paths",
            "steps": [
                "1. Use canonical paths",
                "2. Validate within destination",
                "3. Reject .. components",
                "4. Check symlinks"
            ]
        })
