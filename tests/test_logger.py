"""Tests for logging system."""

import pytest
import logging
from pathlib import Path
from neutron.core.logger import setup_logging, get_logger, NeutronLogger


class TestLogger:
    """Test logging functionality."""

    def test_setup_logging(self, temp_dir):
        """Test setting up logging."""
        log_file = temp_dir / "test.log"
        logger = setup_logging(
            level="DEBUG",
            log_file=str(log_file),
            console_output=False
        )

        assert logger is not None
        assert logger.level == logging.DEBUG
        assert log_file.exists()

    def test_get_logger(self):
        """Test getting logger instance."""
        logger = get_logger("neutron.test")
        assert logger is not None
        assert isinstance(logger, logging.Logger)

    def test_logger_singleton(self):
        """Test that NeutronLogger is a singleton."""
        logger1 = NeutronLogger()
        logger2 = NeutronLogger()
        assert logger1 is logger2

    def test_logger_writes_to_file(self, temp_dir):
        """Test that logger actually writes to file."""
        log_file = temp_dir / "test.log"
        logger = setup_logging(
            level="INFO",
            log_file=str(log_file),
            console_output=False
        )

        test_message = "Test log message"
        logger.info(test_message)

        # Read log file and check for message
        with open(log_file, 'r') as f:
            log_content = f.read()
            assert test_message in log_content

    def test_logger_levels(self, temp_dir):
        """Test different logging levels."""
        log_file = temp_dir / "test.log"
        logger = setup_logging(
            level="WARNING",
            log_file=str(log_file),
            console_output=False
        )

        logger.debug("Debug message")
        logger.info("Info message")
        logger.warning("Warning message")
        logger.error("Error message")

        with open(log_file, 'r') as f:
            log_content = f.read()
            # Only WARNING and ERROR should appear
            assert "Debug message" not in log_content
            assert "Info message" not in log_content
            assert "Warning message" in log_content
            assert "Error message" in log_content
