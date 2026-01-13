"""
Android Emulator Management

Handles Android emulator setup, lifecycle, and configuration for dynamic analysis.
"""

import subprocess
import time
from typing import Optional
from pathlib import Path

from neutron.core.logger import get_logger

logger = get_logger(__name__)


class EmulatorManager:
    """
    Manages Android emulator for dynamic analysis.

    Provides methods to start, stop, and configure the emulator.
    """

    def __init__(self, avd_name: str = "test_avd"):
        """
        Initialize emulator manager.

        Args:
            avd_name: Name of the Android Virtual Device
        """
        self.avd_name = avd_name
        self.emulator_process: Optional[subprocess.Popen] = None

    def is_emulator_running(self) -> bool:
        """
        Check if an emulator is already running.

        Returns:
            True if emulator is running, False otherwise
        """
        try:
            result = subprocess.run(
                ["adb", "devices"],
                capture_output=True,
                text=True,
                check=True
            )
            # Check if any device is listed (excluding header)
            devices = [line for line in result.stdout.splitlines() if "\t" in line]
            return len(devices) > 0
        except subprocess.CalledProcessError:
            return False

    def start_emulator(self, writable_system: bool = True, timeout: int = 120) -> bool:
        """
        Start the Android emulator.

        Args:
            writable_system: Enable writable system partition
            timeout: Timeout in seconds to wait for emulator

        Returns:
            True if emulator started successfully, False otherwise
        """
        if self.is_emulator_running():
            logger.info("Emulator is already running")
            return True

        logger.info(f"Starting Android emulator (AVD: {self.avd_name})...")

        # Build emulator command
        cmd = ["emulator", "-avd", self.avd_name, "-no-snapshot-save"]
        if writable_system:
            cmd.append("-writable-system")

        try:
            # Start emulator in background
            self.emulator_process = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            # Wait for emulator to boot
            logger.info(f"Waiting for emulator to boot (timeout: {timeout}s)...")
            start_time = time.time()

            while time.time() - start_time < timeout:
                if self._wait_for_boot():
                    logger.info("Emulator booted successfully")
                    return True
                time.sleep(2)

            logger.error(f"Emulator failed to boot within {timeout}s")
            self.stop_emulator()
            return False

        except FileNotFoundError:
            logger.error("Emulator binary not found - ensure Android SDK is installed")
            return False
        except Exception as e:
            logger.error(f"Failed to start emulator: {e}")
            return False

    def _wait_for_boot(self) -> bool:
        """
        Wait for emulator to finish booting.

        Returns:
            True if boot complete, False otherwise
        """
        try:
            result = subprocess.run(
                ["adb", "shell", "getprop", "sys.boot_completed"],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.stdout.strip() == "1"
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False

    def stop_emulator(self):
        """Stop the emulator."""
        logger.info("Stopping emulator...")

        try:
            # Try to kill emulator gracefully via adb
            subprocess.run(
                ["adb", "emu", "kill"],
                capture_output=True,
                timeout=10
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            logger.warning("Failed to stop emulator via adb")

        # Kill process if we started it
        if self.emulator_process:
            try:
                self.emulator_process.terminate()
                self.emulator_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.emulator_process.kill()
            finally:
                self.emulator_process = None

        logger.info("Emulator stopped")

    def install_apk(self, apk_path: str) -> bool:
        """
        Install APK on the emulator.

        Args:
            apk_path: Path to APK file

        Returns:
            True if installation successful, False otherwise
        """
        logger.info(f"Installing APK: {apk_path}")

        if not Path(apk_path).exists():
            logger.error(f"APK not found: {apk_path}")
            return False

        try:
            result = subprocess.run(
                ["adb", "install", "-r", apk_path],  # -r for reinstall
                capture_output=True,
                text=True,
                check=True,
                timeout=60
            )
            logger.info(f"APK installed successfully: {result.stdout}")
            return True

        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to install APK: {e.stderr}")
            return False
        except subprocess.TimeoutExpired:
            logger.error("APK installation timed out")
            return False

    def launch_app(self, package_name: str) -> bool:
        """
        Launch an installed app using monkey.

        Args:
            package_name: Android package name

        Returns:
            True if launch successful, False otherwise
        """
        logger.info(f"Launching app: {package_name}")

        try:
            result = subprocess.run(
                ["adb", "shell", "monkey", "-p", package_name, "1"],
                capture_output=True,
                text=True,
                check=True,
                timeout=30
            )
            logger.debug(f"Monkey output: {result.stdout}")
            return True

        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to launch app: {e.stderr}")
            return False
        except subprocess.TimeoutExpired:
            logger.error("App launch timed out")
            return False

    def set_http_proxy(self, host: str = "127.0.0.1", port: int = 8080) -> bool:
        """
        Configure HTTP proxy on emulator.

        Args:
            host: Proxy host
            port: Proxy port

        Returns:
            True if successful, False otherwise
        """
        logger.info(f"Setting HTTP proxy to {host}:{port}")

        try:
            subprocess.run(
                ["adb", "shell", "settings", "put", "global", "http_proxy", f"{host}:{port}"],
                capture_output=True,
                text=True,
                check=True,
                timeout=10
            )
            return True

        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            logger.error(f"Failed to set HTTP proxy: {e}")
            return False

    def clear_http_proxy(self) -> bool:
        """
        Clear HTTP proxy settings.

        Returns:
            True if successful, False otherwise
        """
        logger.info("Clearing HTTP proxy")

        try:
            subprocess.run(
                ["adb", "shell", "settings", "delete", "global", "http_proxy"],
                capture_output=True,
                text=True,
                timeout=10
            )
            return True

        except subprocess.TimeoutExpired:
            logger.error("Failed to clear HTTP proxy")
            return False

    def capture_logcat(self, output_file: str, duration: int = 10) -> bool:
        """
        Capture logcat output.

        Args:
            output_file: Output file path
            duration: Capture duration in seconds

        Returns:
            True if successful, False otherwise
        """
        logger.info(f"Capturing logcat for {duration}s...")

        try:
            with open(output_file, "w") as f:
                proc = subprocess.Popen(
                    ["adb", "logcat", "-d"],  # -d for dump and exit
                    stdout=f,
                    stderr=subprocess.DEVNULL
                )
                time.sleep(duration)
                proc.terminate()
                proc.wait(timeout=5)

            logger.info(f"Logcat saved to {output_file}")
            return True

        except Exception as e:
            logger.error(f"Failed to capture logcat: {e}")
            return False

    def get_package_name(self, smali_dir: str) -> Optional[str]:
        """
        Extract package name from AndroidManifest.xml.

        Args:
            smali_dir: Directory containing decompiled Smali

        Returns:
            Package name if found, None otherwise
        """
        manifest_path = Path(smali_dir) / "AndroidManifest.xml"

        if not manifest_path.exists():
            logger.error(f"AndroidManifest.xml not found in {smali_dir}")
            return None

        try:
            import re
            manifest = manifest_path.read_text()
            match = re.search(r'package="([^"]+)"', manifest)
            if match:
                package_name = match.group(1)
                logger.info(f"Extracted package name: {package_name}")
                return package_name
            else:
                logger.error("Package name not found in manifest")
                return None

        except Exception as e:
            logger.error(f"Failed to parse manifest: {e}")
            return None

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - ensure emulator is stopped."""
        self.stop_emulator()
        self.clear_http_proxy()
