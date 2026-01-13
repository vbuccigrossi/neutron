"""
Detection module loader.

Dynamically loads and manages detection modules.
"""

import os
import importlib.util
from pathlib import Path
from typing import List, Dict, Optional

from neutron.core.logger import get_logger
from neutron.detection.base import DetectionModule

logger = get_logger(__name__)


class DetectionModuleLoader:
    """
    Loads and manages detection modules.

    Automatically discovers and loads modules from the detection directory.
    """

    def __init__(self, modules_dir: str):
        """
        Initialize module loader.

        Args:
            modules_dir: Directory containing detection modules
        """
        self.modules_dir = Path(modules_dir)
        self.modules: List[DetectionModule] = []
        self.module_map: Dict[str, DetectionModule] = {}

    def load_modules(
        self,
        enabled_modules: Optional[List[str]] = None,
        disabled_modules: Optional[List[str]] = None
    ) -> List[DetectionModule]:
        """
        Load detection modules from directory.

        Args:
            enabled_modules: List of module names to enable (None = all)
            disabled_modules: List of module names to disable

        Returns:
            List of loaded modules
        """
        if not self.modules_dir.exists():
            logger.warning(f"Modules directory not found: {self.modules_dir}")
            return []

        enabled_modules = enabled_modules or []
        disabled_modules = disabled_modules or []

        logger.info(f"Loading detection modules from: {self.modules_dir}")

        # Find all Python files in modules directory
        module_files = list(self.modules_dir.glob("*.py"))

        for module_file in module_files:
            # Skip __init__.py and base_module.py
            if module_file.stem in ["__init__", "base_module", "base"]:
                continue

            try:
                module = self._load_module_from_file(module_file)
                if module:
                    # Apply enable/disable filters
                    if enabled_modules and module.metadata.name not in enabled_modules:
                        logger.debug(f"Skipping module (not in enabled list): {module.metadata.name}")
                        continue

                    if module.metadata.name in disabled_modules:
                        logger.debug(f"Skipping module (in disabled list): {module.metadata.name}")
                        continue

                    self.modules.append(module)
                    self.module_map[module.metadata.name] = module
                    logger.info(
                        f"Loaded module: {module.metadata.name} v{module.metadata.version}"
                    )

            except Exception as e:
                logger.error(
                    f"Failed to load module from {module_file}: {e}",
                    exc_info=True
                )

        logger.info(f"Loaded {len(self.modules)} detection modules")
        return self.modules

    def _load_module_from_file(self, file_path: Path) -> Optional[DetectionModule]:
        """
        Load a detection module from a Python file.

        Args:
            file_path: Path to Python file

        Returns:
            DetectionModule instance or None
        """
        module_name = file_path.stem
        package_name = "detection_modules"  # For compatibility

        # Load the module
        spec = importlib.util.spec_from_file_location(
            f"{package_name}.{module_name}",
            file_path
        )

        if not spec or not spec.loader:
            logger.warning(f"Failed to load spec for {file_path}")
            return None

        module = importlib.util.module_from_spec(spec)
        module.__package__ = package_name
        spec.loader.exec_module(module)

        # Find DetectionModule subclasses
        for attr_name in dir(module):
            attr = getattr(module, attr_name)

            if (isinstance(attr, type) and
                issubclass(attr, DetectionModule) and
                attr != DetectionModule):
                try:
                    instance = attr()
                    return instance
                except Exception as e:
                    logger.error(f"Error instantiating {attr_name}: {e}")
                    continue

        return None

    def get_module(self, name: str) -> Optional[DetectionModule]:
        """
        Get a module by name.

        Args:
            name: Module name

        Returns:
            DetectionModule instance or None
        """
        return self.module_map.get(name)

    def get_enabled_modules(self) -> List[DetectionModule]:
        """Get list of enabled modules."""
        return [m for m in self.modules if m.is_enabled()]

    def get_modules_by_category(self, category: str) -> List[DetectionModule]:
        """
        Get modules by category.

        Args:
            category: Category name

        Returns:
            List of modules in category
        """
        return [
            m for m in self.modules
            if m.metadata.category == category
        ]

    def get_modules_by_severity(self, severity: str) -> List[DetectionModule]:
        """
        Get modules by minimum severity.

        Args:
            severity: Minimum severity level

        Returns:
            List of modules with matching severity
        """
        from neutron.detection.base import Severity

        min_severity = Severity(severity)
        return [
            m for m in self.modules
            if m.metadata.severity >= min_severity
        ]

    def list_modules(self) -> List[Dict[str, str]]:
        """
        List all loaded modules with metadata.

        Returns:
            List of module information dictionaries
        """
        return [
            {
                "name": m.metadata.name,
                "version": m.metadata.version,
                "category": m.metadata.category,
                "severity": m.metadata.severity.value,
                "enabled": m.metadata.enabled,
                "description": m.metadata.description,
            }
            for m in self.modules
        ]
