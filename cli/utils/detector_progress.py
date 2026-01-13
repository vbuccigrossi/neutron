"""
Progress tracking for detector modules.
"""

from typing import List, Dict


class DetectorProgress:
    """Track progress of detector modules during analysis."""

    def __init__(self, total_modules: int = 44):
        """
        Initialize detector progress tracker.

        Args:
            total_modules: Total number of detection modules
        """
        self.total_modules = total_modules
        self.completed_modules = 0
        self.current_module = None
        self.findings_by_module = {}

    def start_module(self, module_name: str):
        """Mark a module as started."""
        self.current_module = module_name

    def complete_module(self, module_name: str, findings_count: int = 0):
        """
        Mark a module as completed.

        Args:
            module_name: Name of the module
            findings_count: Number of findings from this module
        """
        self.completed_modules += 1
        self.findings_by_module[module_name] = findings_count
        self.current_module = None

    def get_progress_percentage(self) -> float:
        """Get current progress as a percentage."""
        if self.total_modules == 0:
            return 100.0
        return (self.completed_modules / self.total_modules) * 100

    def get_total_findings(self) -> int:
        """Get total findings across all modules."""
        return sum(self.findings_by_module.values())

    def get_status_text(self) -> str:
        """Get human-readable status text."""
        if self.current_module:
            return f"Running {self.current_module}..."
        elif self.completed_modules == self.total_modules:
            return "Analysis complete"
        else:
            return f"Completed {self.completed_modules}/{self.total_modules} modules"

    def get_summary(self) -> Dict:
        """Get summary of detection results."""
        return {
            'total_modules': self.total_modules,
            'completed_modules': self.completed_modules,
            'total_findings': self.get_total_findings(),
            'findings_by_module': self.findings_by_module
        }
