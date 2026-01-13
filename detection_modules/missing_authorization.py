"""
Missing Authorization Detector

Detects missing authorization checks including:
- Missing permission checks before privileged operations
- Insecure Direct Object References (IDOR)
- Horizontal privilege escalation (accessing other users' data)
- Vertical privilege escalation (accessing admin functions)
- Missing role-based access control (RBAC)

CWE-862: Missing Authorization
CWE-639: Authorization Bypass Through User-Controlled Key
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


class MissingAuthorizationDetector(DetectionModule):
    """Detector for missing authorization vulnerabilities."""

    # Authorization check functions
    AUTHZ_CHECK_FUNCTIONS = {
        # Generic
        "check_permission", "has_permission", "is_authorized",
        "can_access", "verify_access", "authorize",
        # Role-based
        "check_role", "has_role", "is_admin", "is_owner",
        "require_role", "verify_role",
        # Resource-based
        "check_access", "owns_resource", "can_modify",
        "check_ownership", "verify_ownership",
        # Framework-specific
        "checkPermission", "hasPermission", "isGranted",
        "canAccess", "isAllowed", "enforcePermission"
    }

    # Privileged operations requiring authorization
    PRIVILEGED_OPERATIONS = {
        # User management
        "delete_user", "update_user", "modify_user",
        "create_admin", "promote_user", "demote_user",
        # Data modification
        "update_record", "delete_record", "modify_record",
        "edit_post", "delete_post", "publish_post",
        # Administrative
        "change_settings", "modify_config", "update_permissions",
        "grant_access", "revoke_access", "assign_role",
        # Financial
        "transfer_funds", "approve_transaction", "refund",
        "modify_balance", "update_price"
    }

    # User ID parameter patterns
    USER_ID_PARAMS = {
        "user_id", "userId", "uid", "user",
        "account_id", "accountId", "aid",
        "customer_id", "customerId", "cid",
        "member_id", "memberId"
    }

    # Resource ID parameter patterns
    RESOURCE_ID_PARAMS = {
        "id", "resource_id", "resourceId",
        "object_id", "objectId", "oid",
        "doc_id", "docId", "document_id",
        "file_id", "fileId", "post_id", "postId"
    }

    # Database access functions
    DB_ACCESS_FUNCTIONS = {
        # SELECT
        "SELECT", "select", "query", "find", "get",
        "findById", "getById", "fetchById",
        # UPDATE
        "UPDATE", "update", "modify", "edit",
        "updateById", "modifyById",
        # DELETE
        "DELETE", "delete", "remove", "destroy",
        "deleteById", "removeById"
    }

    # Admin-only endpoints/functions
    ADMIN_FUNCTIONS = {
        "admin_panel", "admin_dashboard", "manage_users",
        "system_settings", "server_config", "debug_console",
        "execute_query", "run_command", "system_info"
    }

    def __init__(self):
        """Initialize missing authorization detector."""
        super().__init__()
        self.confidence_calc = ConfidenceCalculator(base_confidence=0.70)
        self.context_analyzer = ContextAnalyzer(window_size=30)
        self.pattern_matcher = PatternMatcher()

    def gather_constraints(self, solver, disasm: List[Dict], calls: List[Dict],
                          strings: List[str], graph: Dict[str, Any],
                          binary_path: str) -> None:
        """
        Gather constraints for missing authorization detection.

        Phase 1: Identify potential authorization bypass locations.
        """
        if not disasm or not calls:
            return

        # Check 1: Privileged operations without authorization checks
        self._detect_missing_permission_checks(solver, disasm, calls, strings)

        # Check 2: Insecure Direct Object References (IDOR)
        self._detect_idor_vulnerabilities(solver, disasm, calls, strings)

        # Check 3: Missing ownership verification
        self._detect_missing_ownership_checks(solver, disasm, calls, strings)

        # Check 4: Admin functions without role checks
        self._detect_missing_role_checks(solver, disasm, calls, strings)

        # Check 5: User-controlled access without validation
        self._detect_user_controlled_access(solver, disasm, calls, strings)

    def _detect_missing_permission_checks(self, solver, disasm: List[Dict],
                                         calls: List[Dict], strings: List[str]) -> None:
        """Detect privileged operations without permission checks."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is a privileged operation
            is_privileged = any(priv_op in target.lower()
                              for priv_op in self.PRIVILEGED_OPERATIONS)

            if not is_privileged:
                continue

            # Look back for authorization checks
            has_authz_check = False
            lookback_range = 60

            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            start_idx = max(0, call_idx - lookback_range)
            for j in range(start_idx, call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    if any(authz_func in prev_target.lower()
                          for authz_func in self.AUTHZ_CHECK_FUNCTIONS):
                        has_authz_check = True
                        break

            if not has_authz_check:
                vuln_var = Bool(f"missing_authz_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Missing authz check before {target} at {call_addr:#x}")

    def _detect_idor_vulnerabilities(self, solver, disasm: List[Dict],
                                    calls: List[Dict], strings: List[str]) -> None:
        """Detect Insecure Direct Object References."""
        # Look for patterns: getById(user_input) without ownership check
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is a database access by ID
            is_db_access = any(db_func in target
                             for db_func in self.DB_ACCESS_FUNCTIONS)

            if not is_db_access:
                continue

            # Check if accessing by user-controlled ID
            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            # Look for ID parameter loading before call
            has_user_input = False
            lookback = 10

            for j in range(max(0, call_idx - lookback), call_idx):
                instr = disasm[j]
                operands = instr.get("operands", "").lower()

                # Check for user ID parameter names
                if any(param in operands for param in self.USER_ID_PARAMS):
                    has_user_input = True
                    break

                if any(param in operands for param in self.RESOURCE_ID_PARAMS):
                    has_user_input = True
                    break

            if not has_user_input:
                continue

            # Check if there's ownership verification after the call
            has_ownership_check = False
            lookforward = 20

            for j in range(call_idx + 1, min(call_idx + lookforward, len(disasm))):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    next_call = call_map[instr_addr]
                    next_target = next_call.get("target", "")

                    # Check for ownership verification
                    if any(check in next_target.lower()
                          for check in ["owns", "owner", "check_access", "verify_access"]):
                        has_ownership_check = True
                        break

            if not has_ownership_check:
                vuln_var = Bool(f"idor_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Potential IDOR at {call_addr:#x}: {target}")

    def _detect_missing_ownership_checks(self, solver, disasm: List[Dict],
                                        calls: List[Dict], strings: List[str]) -> None:
        """Detect operations on resources without ownership verification."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Look for UPDATE/DELETE operations
            is_modification = any(op in target.upper()
                                for op in ["UPDATE", "DELETE", "MODIFY", "REMOVE"])

            if not is_modification:
                continue

            # Check for ownership verification
            has_ownership_check = False
            lookback_range = 40

            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            start_idx = max(0, call_idx - lookback_range)
            for j in range(start_idx, call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    # Check for ownership/access verification
                    if any(check in prev_target.lower()
                          for check in ["owns", "owner", "belongs_to",
                                       "check_ownership", "verify_ownership",
                                       "can_modify", "can_delete"]):
                        has_ownership_check = True
                        break

            if not has_ownership_check:
                vuln_var = Bool(f"missing_ownership_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Missing ownership check before {target} at {call_addr:#x}")

    def _detect_missing_role_checks(self, solver, disasm: List[Dict],
                                   calls: List[Dict], strings: List[str]) -> None:
        """Detect admin functions without role verification."""
        call_map = {call["address"]: call for call in calls}

        for i, call in enumerate(calls):
            target = call.get("target", "")
            call_addr = call.get("address")

            # Check if this is an admin function
            is_admin_func = any(admin_func in target.lower()
                              for admin_func in self.ADMIN_FUNCTIONS)

            if not is_admin_func:
                # Also check strings for admin endpoints
                is_admin_func = any(
                    "admin" in s.lower() or "manage" in s.lower()
                    for s in strings
                )

            if not is_admin_func:
                continue

            # Look for role checks
            has_role_check = False
            lookback_range = 50

            call_idx = next((idx for idx, instr in enumerate(disasm)
                           if instr.get("address") == call_addr), -1)

            if call_idx == -1:
                continue

            start_idx = max(0, call_idx - lookback_range)
            for j in range(start_idx, call_idx):
                instr = disasm[j]
                instr_addr = instr.get("address")

                if instr_addr in call_map:
                    prev_call = call_map[instr_addr]
                    prev_target = prev_call.get("target", "")

                    # Check for role verification
                    if any(check in prev_target.lower()
                          for check in ["is_admin", "check_role", "has_role",
                                       "require_admin", "verify_role"]):
                        has_role_check = True
                        break

            if not has_role_check:
                vuln_var = Bool(f"missing_role_check_{call_addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"Missing role check for admin function at {call_addr:#x}")

    def _detect_user_controlled_access(self, solver, disasm: List[Dict],
                                      calls: List[Dict], strings: List[str]) -> None:
        """Detect user-controlled access to resources without validation."""
        # Look for patterns where user input directly controls resource access
        for i in range(len(disasm) - 5):
            sequence = disasm[i:i+5]

            # Pattern: load user_id → load resource_id → access without check
            has_user_param = False
            has_resource_access = False

            for instr in sequence:
                operands = instr.get("operands", "").lower()

                if any(param in operands for param in self.USER_ID_PARAMS):
                    has_user_param = True

                if any(param in operands for param in self.RESOURCE_ID_PARAMS):
                    has_resource_access = True

            if has_user_param and has_resource_access:
                addr = sequence[0].get("address")
                vuln_var = Bool(f"user_controlled_access_{addr:x}")
                solver.add(vuln_var == True)
                logger.debug(f"User-controlled resource access at {addr:#x}")

    def check_feasibility(self, solver, model, disasm: List[Dict],
                         calls: List[Dict], strings: List[str],
                         graph: Dict[str, Any], binary_path: str) -> List[Dict]:
        """
        Check feasibility and generate findings for missing authorization.

        Phase 2: Validate constraints and create detailed findings.
        """
        findings = []

        for decl in solver.assertions():
            decl_str = str(decl)

            if "missing_authz_" in decl_str:
                findings.extend(self._create_missing_authz_finding(
                    decl_str, disasm, calls))

            elif "idor_" in decl_str:
                findings.extend(self._create_idor_finding(
                    decl_str, disasm, calls))

            elif "missing_ownership_" in decl_str:
                findings.extend(self._create_ownership_finding(
                    decl_str, disasm, calls))

            elif "missing_role_check_" in decl_str:
                findings.extend(self._create_role_check_finding(
                    decl_str, disasm, calls))

            elif "user_controlled_access_" in decl_str:
                findings.extend(self._create_user_controlled_finding(
                    decl_str, disasm, calls))

        return findings

    def _create_missing_authz_finding(self, decl_str: str, disasm: List[Dict],
                                      calls: List[Dict]) -> List[Dict]:
        """Create finding for missing authorization check."""
        findings = []

        match = re.search(r"missing_authz_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)
        if not call:
            return findings

        target = call.get("target", "unknown")

        indicators = [ConfidenceIndicator.TAINT_CONFIRMED]

        # Higher confidence for critical operations
        if any(op in target.lower() for op in ["delete", "admin", "grant"]):
            indicators.append(ConfidenceIndicator.MULTIPLE_INDICATORS)

        confidence = self.confidence_calc.calculate(indicators)

        findings.append({
            "type": "missing_authorization",
            "severity": "CRITICAL",
            "confidence": confidence,
            "address": addr,
            "description": f"Privileged operation '{target}' without authorization check",
            "cwe": "CWE-862",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Missing authorization",
                "function": target,
                "issue": "No permission verification before privileged operation"
            },
            "remediation": self._get_remediation("missing_authz", target)
        })

        return findings

    def _create_idor_finding(self, decl_str: str, disasm: List[Dict],
                            calls: List[Dict]) -> List[Dict]:
        """Create finding for IDOR vulnerability."""
        findings = []

        match = re.search(r"idor_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)
        if not call:
            return findings

        target = call.get("target", "unknown")

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.MULTIPLE_INDICATORS
        ])

        findings.append({
            "type": "missing_authorization",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"Insecure Direct Object Reference in '{target}'",
            "cwe": "CWE-639",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "IDOR (Insecure Direct Object Reference)",
                "function": target,
                "issue": "User-controlled ID accesses resource without ownership check"
            },
            "remediation": self._get_remediation("idor")
        })

        return findings

    def _create_ownership_finding(self, decl_str: str, disasm: List[Dict],
                                  calls: List[Dict]) -> List[Dict]:
        """Create finding for missing ownership check."""
        findings = []

        match = re.search(r"missing_ownership_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)
        call = next((c for c in calls if c.get("address") == addr), None)
        if not call:
            return findings

        target = call.get("target", "unknown")

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED
        ])

        findings.append({
            "type": "missing_authorization",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": f"Resource modification without ownership verification in '{target}'",
            "cwe": "CWE-862",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Missing ownership check",
                "function": target,
                "issue": "Resource modified without verifying user owns it"
            },
            "remediation": self._get_remediation("ownership")
        })

        return findings

    def _create_role_check_finding(self, decl_str: str, disasm: List[Dict],
                                   calls: List[Dict]) -> List[Dict]:
        """Create finding for missing role check."""
        findings = []

        match = re.search(r"missing_role_check_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.TAINT_CONFIRMED,
            ConfidenceIndicator.MULTIPLE_INDICATORS
        ])

        findings.append({
            "type": "missing_authorization",
            "severity": "CRITICAL",
            "confidence": confidence,
            "address": addr,
            "description": "Admin function accessible without role verification",
            "cwe": "CWE-862",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "Missing role check",
                "issue": "Administrative function lacks role-based access control"
            },
            "remediation": self._get_remediation("role_check")
        })

        return findings

    def _create_user_controlled_finding(self, decl_str: str, disasm: List[Dict],
                                       calls: List[Dict]) -> List[Dict]:
        """Create finding for user-controlled access."""
        findings = []

        match = re.search(r"user_controlled_access_([0-9a-f]+)", decl_str)
        if not match:
            return findings

        addr = int(match.group(1), 16)

        confidence = self.confidence_calc.calculate([
            ConfidenceIndicator.USER_INPUT_DETECTED
        ])

        findings.append({
            "type": "missing_authorization",
            "severity": "HIGH",
            "confidence": confidence,
            "address": addr,
            "description": "User-controlled resource access without validation",
            "cwe": "CWE-639",
            "owasp": "A01:2021",
            "details": {
                "vulnerability": "User-controlled access",
                "issue": "User input directly controls resource access"
            },
            "remediation": self._get_remediation("user_controlled")
        })

        return findings

    def _get_remediation(self, vuln_type: str, context: str = "") -> Dict[str, str]:
        """Get remediation guidance based on vulnerability type."""
        remediation = {
            "missing_authz": {
                "summary": "Add permission check before privileged operation",
                "steps": [
                    "1. Identify required permissions for this operation",
                    "2. Add authorization check before executing operation",
                    "3. Fail securely if user lacks permissions",
                    "4. Log authorization failures for monitoring"
                ],
                "code_example": f"""
// BAD: No authorization check
void {context}(int resourceId) {{
    database.modify(resourceId, newData);
}}

// GOOD: Proper authorization
void {context}(int resourceId, User currentUser) {{
    if (!currentUser.hasPermission("modify_resource")) {{
        throw new ForbiddenException("Insufficient permissions");
    }}

    Resource resource = database.get(resourceId);
    if (!resource.ownedBy(currentUser.getId())) {{
        throw new ForbiddenException("Cannot modify another user's resource");
    }}

    database.modify(resourceId, newData);
    logger.info("User " + currentUser.getId() + " modified resource " + resourceId);
}}
"""
            },
            "idor": {
                "summary": "Implement ownership verification for resource access",
                "steps": [
                    "1. Never trust user-supplied IDs directly",
                    "2. Verify user owns or has access to the resource",
                    "3. Use session data, not request parameters, to identify user",
                    "4. Implement indirect object references where possible"
                ],
                "code_example": """
// BAD: Direct access by user-supplied ID
@GetMapping("/user/{userId}/profile")
public Profile getProfile(@PathVariable int userId) {
    return database.getProfile(userId);  // Any user can access any profile!
}

// GOOD: Verify ownership
@GetMapping("/user/{userId}/profile")
public Profile getProfile(@PathVariable int userId, @AuthUser User currentUser) {
    if (userId != currentUser.getId() && !currentUser.isAdmin()) {
        throw new ForbiddenException("Cannot access another user's profile");
    }
    return database.getProfile(userId);
}

// BETTER: Use session, not URL parameter
@GetMapping("/profile")
public Profile getProfile(@AuthUser User currentUser) {
    return database.getProfile(currentUser.getId());
}

// BEST: Indirect reference
@GetMapping("/profile/{token}")
public Profile getProfile(@PathVariable String token, @AuthUser User currentUser) {
    int userId = tokenService.resolveUserId(token);
    if (userId != currentUser.getId()) {
        throw new ForbiddenException("Invalid token");
    }
    return database.getProfile(userId);
}
"""
            },
            "ownership": {
                "summary": "Verify resource ownership before modification",
                "steps": [
                    "1. Load the resource from database",
                    "2. Check if current user owns the resource",
                    "3. Verify user has permission to perform operation",
                    "4. Only then proceed with modification"
                ],
                "code_example": """
// BAD: No ownership check
void deletePost(int postId) {
    database.delete("posts", postId);
}

// GOOD: Verify ownership
void deletePost(int postId, int currentUserId) {
    Post post = database.getPost(postId);

    if (post == null) {
        throw new NotFoundException("Post not found");
    }

    if (post.getAuthorId() != currentUserId) {
        throw new ForbiddenException("Cannot delete another user's post");
    }

    database.delete("posts", postId);
}
"""
            },
            "role_check": {
                "summary": "Implement role-based access control for admin functions",
                "steps": [
                    "1. Define roles and permissions clearly",
                    "2. Check user role before granting access",
                    "3. Use framework RBAC features when available",
                    "4. Implement defense in depth (multiple checks)"
                ],
                "code_example": """
// BAD: No role check
@GetMapping("/admin/users")
public List<User> getAllUsers() {
    return database.getAllUsers();
}

// GOOD: Role-based access control
@GetMapping("/admin/users")
@RequireRole("ADMIN")
public List<User> getAllUsers(@AuthUser User currentUser) {
    if (!currentUser.hasRole("ADMIN")) {
        throw new ForbiddenException("Admin access required");
    }
    logger.info("Admin " + currentUser.getId() + " accessed user list");
    return database.getAllUsers();
}

// BETTER: Attribute-based access control
@GetMapping("/admin/users")
@PreAuthorize("hasRole('ADMIN') and #user.department == 'IT'")
public List<User> getAllUsers(@AuthUser User currentUser) {
    return database.getAllUsers();
}
"""
            },
            "user_controlled": {
                "summary": "Validate user-controlled resource access",
                "steps": [
                    "1. Never trust user input for access control decisions",
                    "2. Validate against whitelist of allowed resources",
                    "3. Use server-side session data for user identity",
                    "4. Implement proper authorization checks"
                ],
                "code_example": """
// BAD: User controls both user ID and resource ID
@GetMapping("/documents/{docId}")
public Document getDocument(@PathVariable int docId,
                           @RequestParam int userId) {
    return database.getDocument(docId);  // userId ignored!
}

// GOOD: Session-based access control
@GetMapping("/documents/{docId}")
public Document getDocument(@PathVariable int docId,
                           @AuthUser User currentUser) {
    Document doc = database.getDocument(docId);

    if (!doc.canBeAccessedBy(currentUser.getId())) {
        throw new ForbiddenException("Access denied");
    }

    return doc;
}
"""
            }
        }

        return remediation.get(vuln_type, {
            "summary": "Implement proper authorization controls",
            "steps": [
                "1. Review authorization requirements",
                "2. Implement permission checks before operations",
                "3. Verify resource ownership",
                "4. Add comprehensive access control testing"
            ]
        })
