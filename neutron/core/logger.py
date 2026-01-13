"""
Logging system for Neutron.

Provides structured logging with multiple handlers and contexts.
"""

import logging
import sys
from pathlib import Path
from typing import Optional
from rich.console import Console
from rich.logging import RichHandler


class NeutronLogger:
    """
    Centralized logging for Neutron.

    Supports both file and console output with Rich formatting.
    """

    _instance = None
    _initialized = False

    def __new__(cls):
        """Singleton pattern to ensure one logger instance."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        """Initialize logger (only once)."""
        if not self._initialized:
            self.console = Console()
            self.loggers = {}
            NeutronLogger._initialized = True

    def setup(
        self,
        name: str = "neutron",
        level: str = "INFO",
        log_file: Optional[str] = None,
        console_output: bool = True,
        log_format: Optional[str] = None
    ):
        """
        Set up logging configuration.

        Args:
            name: Logger name
            level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            log_file: Path to log file (optional)
            console_output: Whether to output to console
            log_format: Custom log format string
        """
        logger = logging.getLogger(name)
        logger.setLevel(getattr(logging, level.upper()))

        # Remove existing handlers
        logger.handlers.clear()

        # File handler
        if log_file:
            log_path = Path(log_file)
            log_path.parent.mkdir(parents=True, exist_ok=True)

            file_handler = logging.FileHandler(log_file)
            file_handler.setLevel(logging.DEBUG)  # Capture everything in file

            if log_format:
                file_formatter = logging.Formatter(log_format)
            else:
                file_formatter = logging.Formatter(
                    '%(asctime)s - %(name)s - %(levelname)s - %(funcName)s:%(lineno)d - %(message)s'
                )
            file_handler.setFormatter(file_formatter)
            logger.addHandler(file_handler)

        # Console handler with Rich
        if console_output:
            console_handler = RichHandler(
                console=self.console,
                show_time=True,
                show_path=False,
                rich_tracebacks=True,
                tracebacks_show_locals=True
            )
            console_handler.setLevel(getattr(logging, level.upper()))
            logger.addHandler(console_handler)

        self.loggers[name] = logger
        return logger

    def get_logger(self, name: str = "neutron") -> logging.Logger:
        """
        Get a logger instance.

        Args:
            name: Logger name

        Returns:
            Logger instance
        """
        if name not in self.loggers:
            # Create a child logger
            return logging.getLogger(name)
        return self.loggers[name]


# Global logger instance
_logger_instance = NeutronLogger()


def setup_logging(
    level: str = "INFO",
    log_file: Optional[str] = None,
    console_output: bool = True,
    log_format: Optional[str] = None
) -> logging.Logger:
    """
    Set up logging for Neutron.

    Args:
        level: Logging level
        log_file: Path to log file
        console_output: Enable console output
        log_format: Custom log format

    Returns:
        Configured logger instance
    """
    return _logger_instance.setup(
        name="neutron",
        level=level,
        log_file=log_file,
        console_output=console_output,
        log_format=log_format
    )


def get_logger(name: str = "neutron") -> logging.Logger:
    """
    Get a logger instance.

    Args:
        name: Logger name (e.g., "neutron.analysis", "neutron.detection")

    Returns:
        Logger instance
    """
    return _logger_instance.get_logger(name)


def get_console() -> Console:
    """Get the Rich console instance."""
    return _logger_instance.console
