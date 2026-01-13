"""
Configuration management for Neutron.

Handles loading configuration from files, environment variables,
and provides sensible defaults.
"""

import os
import yaml
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass, field


@dataclass
class GhidraConfig:
    """Ghidra-specific configuration."""
    install_path: str = "/opt/ghidra/ghidra_11.3.1_PUBLIC"
    analyze_headless: str = ""
    scripts_dir: str = ""
    project_dir: str = "/tmp/neutron_ghidra_projects"
    timeout: int = 300  # seconds

    def __post_init__(self):
        if not self.analyze_headless:
            self.analyze_headless = os.path.join(
                self.install_path, "support", "analyzeHeadless"
            )
        if not self.scripts_dir:
            # Default to project's ghidra_scripts directory
            self.scripts_dir = str(
                Path(__file__).parent.parent.parent / "ghidra_scripts"
            )


@dataclass
class AndroidConfig:
    """Android SDK and emulator configuration."""
    sdk_root: str = ""
    platform_tools: str = ""
    emulator: str = ""
    adb: str = "adb"
    avd_name: str = "neutron_test_avd"
    system_image: str = "system-images;android-30;google_apis;x86_64"
    emulator_timeout: int = 300

    def __post_init__(self):
        if not self.sdk_root:
            self.sdk_root = os.environ.get("ANDROID_SDK_ROOT",
                                          os.path.expanduser("~/Android/Sdk"))
        if not self.platform_tools:
            self.platform_tools = os.path.join(self.sdk_root, "platform-tools")
        if not self.emulator:
            self.emulator = os.path.join(self.sdk_root, "emulator", "emulator")


@dataclass
class FridaConfig:
    """Frida configuration."""
    version: str = "16.4.2"
    server_arch: str = "x86_64"
    hooks_script: str = ""

    def __post_init__(self):
        if not self.hooks_script:
            self.hooks_script = str(
                Path(__file__).parent.parent.parent / "frida_hooks.js"
            )


@dataclass
class AnalysisConfig:
    """Analysis-specific configuration."""
    # Output directories
    output_dir: str = "./neutron_output"
    temp_dir: str = "/tmp/neutron_temp"
    apk_extract_dir: str = "./neutron_output/apk_extract"
    apk_smali_dir: str = "./neutron_output/apk_smali"

    # Analysis options
    max_findings: int = 1000
    min_severity: Optional[str] = None  # None, LOW, MEDIUM, HIGH, CRITICAL
    enable_graph_generation: bool = False
    enable_source_mapping: bool = True
    verbose: bool = False

    # Detection modules
    modules_dir: str = ""
    enabled_modules: list = field(default_factory=list)
    disabled_modules: list = field(default_factory=list)

    # Performance
    parallel_analysis: bool = True
    max_workers: int = 4
    cache_results: bool = True
    cache_dir: str = "./neutron_output/cache"

    def __post_init__(self):
        if not self.modules_dir:
            self.modules_dir = str(
                Path(__file__).parent.parent.parent / "detection_modules"
            )


@dataclass
class MitmConfig:
    """MITM proxy configuration."""
    enabled: bool = False
    port: int = 8080
    script_path: str = ""
    log_file: str = "./neutron_output/mitmproxy.log"

    def __post_init__(self):
        if not self.script_path:
            self.script_path = str(
                Path(__file__).parent.parent.parent / "mitm_script.py"
            )


@dataclass
class LoggingConfig:
    """Logging configuration."""
    level: str = "INFO"  # DEBUG, INFO, WARNING, ERROR, CRITICAL
    log_file: str = "./neutron_output/neutron.log"
    console_output: bool = True
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"


class Config:
    """
    Main configuration class for Neutron.

    Loads configuration from multiple sources in order of priority:
    1. Explicit parameters
    2. Environment variables
    3. Configuration file (neutron.yaml)
    4. Default values
    """

    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize configuration.

        Args:
            config_file: Path to YAML configuration file. If None, looks for
                        neutron.yaml in current directory or ~/.neutron/config.yaml
        """
        self.config_file = self._find_config_file(config_file)
        self._config_data = self._load_config_file()

        # Initialize sub-configurations
        self.ghidra = self._init_ghidra_config()
        self.android = self._init_android_config()
        self.frida = self._init_frida_config()
        self.analysis = self._init_analysis_config()
        self.mitm = self._init_mitm_config()
        self.logging = self._init_logging_config()

    def _find_config_file(self, config_file: Optional[str]) -> Optional[Path]:
        """Find configuration file from various locations."""
        if config_file:
            path = Path(config_file)
            if path.exists():
                return path
            raise FileNotFoundError(f"Config file not found: {config_file}")

        # Check current directory
        current_dir_config = Path("neutron.yaml")
        if current_dir_config.exists():
            return current_dir_config

        # Check user config directory
        user_config = Path.home() / ".neutron" / "config.yaml"
        if user_config.exists():
            return user_config

        # Check project directory
        project_config = Path(__file__).parent.parent.parent / "neutron.yaml"
        if project_config.exists():
            return project_config

        return None

    def _load_config_file(self) -> Dict[str, Any]:
        """Load configuration from YAML file."""
        if not self.config_file:
            return {}

        try:
            with open(self.config_file, 'r') as f:
                return yaml.safe_load(f) or {}
        except Exception as e:
            print(f"Warning: Failed to load config file {self.config_file}: {e}")
            return {}

    def _init_ghidra_config(self) -> GhidraConfig:
        """Initialize Ghidra configuration."""
        ghidra_data = self._config_data.get('ghidra', {})

        # Override with environment variables
        if 'GHIDRA_INSTALL_DIR' in os.environ:
            ghidra_data['install_path'] = os.environ['GHIDRA_INSTALL_DIR']

        return GhidraConfig(**ghidra_data)

    def _init_android_config(self) -> AndroidConfig:
        """Initialize Android configuration."""
        android_data = self._config_data.get('android', {})

        # Override with environment variables
        if 'ANDROID_SDK_ROOT' in os.environ:
            android_data['sdk_root'] = os.environ['ANDROID_SDK_ROOT']

        return AndroidConfig(**android_data)

    def _init_frida_config(self) -> FridaConfig:
        """Initialize Frida configuration."""
        frida_data = self._config_data.get('frida', {})
        return FridaConfig(**frida_data)

    def _init_analysis_config(self) -> AnalysisConfig:
        """Initialize analysis configuration."""
        analysis_data = self._config_data.get('analysis', {})
        return AnalysisConfig(**analysis_data)

    def _init_mitm_config(self) -> MitmConfig:
        """Initialize MITM configuration."""
        mitm_data = self._config_data.get('mitm', {})
        return MitmConfig(**mitm_data)

    def _init_logging_config(self) -> LoggingConfig:
        """Initialize logging configuration."""
        logging_data = self._config_data.get('logging', {})
        return LoggingConfig(**logging_data)

    def create_output_directories(self):
        """Create all necessary output directories."""
        dirs = [
            self.analysis.output_dir,
            self.analysis.temp_dir,
            self.analysis.apk_extract_dir,
            self.analysis.apk_smali_dir,
            self.analysis.cache_dir,
            self.ghidra.project_dir,
        ]

        for dir_path in dirs:
            Path(dir_path).mkdir(parents=True, exist_ok=True)

    def to_dict(self) -> Dict[str, Any]:
        """Export configuration as dictionary."""
        return {
            'ghidra': self.ghidra.__dict__,
            'android': self.android.__dict__,
            'frida': self.frida.__dict__,
            'analysis': self.analysis.__dict__,
            'mitm': self.mitm.__dict__,
            'logging': self.logging.__dict__,
        }

    def save(self, path: Optional[str] = None):
        """Save current configuration to YAML file."""
        output_path = Path(path) if path else self.config_file
        if not output_path:
            output_path = Path("neutron.yaml")

        with open(output_path, 'w') as f:
            yaml.dump(self.to_dict(), f, default_flow_style=False, indent=2)

    @classmethod
    def create_default_config(cls, output_path: str = "neutron.yaml"):
        """Create a default configuration file."""
        config = cls()
        config.save(output_path)
        return config
