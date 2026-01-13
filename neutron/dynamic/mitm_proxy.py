"""
MITM Proxy Management

Manages mitmproxy for network traffic analysis.
"""

import subprocess
import time
from typing import Optional
from pathlib import Path

from neutron.core.logger import get_logger

logger = get_logger(__name__)


class MITMProxyManager:
    """
    Manages mitmproxy for intercepting network traffic.

    Provides transparent HTTP/HTTPS interception and logging.
    """

    def __init__(self, script_path: Optional[str] = None, log_file: str = "mitmproxy.log"):
        """
        Initialize MITM proxy manager.

        Args:
            script_path: Path to mitmproxy script (default: mitm_script.py)
            log_file: Output log file
        """
        self.script_path = Path(script_path) if script_path else Path("mitm_script.py")
        self.log_file = log_file
        self.proxy_process: Optional[subprocess.Popen] = None
        self.output_file: Optional[object] = None

    def start_proxy(self, port: int = 8080) -> bool:
        """
        Start mitmproxy.

        Args:
            port: Proxy port

        Returns:
            True if started successfully, False otherwise
        """
        if not self.script_path.exists():
            logger.error(f"MITM script not found: {self.script_path}")
            return False

        logger.info(f"Starting mitmproxy on port {port}...")

        try:
            # Open output file
            self.output_file = open("mitmproxy_out.log", "w")

            # Start mitmproxy
            cmd = [
                "mitmproxy",
                "-m", "transparent",
                "-s", str(self.script_path),
                "-w", self.log_file,
                "--listen-port", str(port)
            ]

            self.proxy_process = subprocess.Popen(
                cmd,
                stdout=self.output_file,
                stderr=self.output_file,
                text=True
            )

            # Give it time to start
            time.sleep(5)

            # Check if still running
            if self.proxy_process.poll() is None:
                logger.info("mitmproxy started successfully")
                return True
            else:
                logger.error("mitmproxy failed to start")
                return False

        except FileNotFoundError:
            logger.error("mitmproxy not found - install with: pip install mitmproxy")
            return False
        except Exception as e:
            logger.error(f"Failed to start mitmproxy: {e}")
            return False

    def stop_proxy(self):
        """Stop mitmproxy."""
        logger.info("Stopping mitmproxy...")

        if self.proxy_process:
            try:
                self.proxy_process.terminate()
                self.proxy_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proxy_process.kill()
            finally:
                self.proxy_process = None

        if self.output_file:
            try:
                self.output_file.close()
            except:
                pass
            finally:
                self.output_file = None

        logger.info("mitmproxy stopped")

    def get_captured_traffic(self) -> str:
        """
        Get captured network traffic.

        Returns:
            Traffic log contents
        """
        if Path(self.log_file).exists():
            return Path(self.log_file).read_text()
        return ""

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.stop_proxy()
