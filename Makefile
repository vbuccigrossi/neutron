# Neutron Makefile
# Common development tasks

.PHONY: help install install-dev test lint format clean setup run

help:
	@echo "Neutron - Development Commands"
	@echo "=============================="
	@echo "make install        - Install package in production mode"
	@echo "make install-dev    - Install package with development dependencies"
	@echo "make test           - Run test suite"
	@echo "make test-cov       - Run tests with coverage report"
	@echo "make lint           - Run linters (flake8, pylint, mypy)"
	@echo "make format         - Format code with black and isort"
	@echo "make format-check   - Check code formatting without changes"
	@echo "make clean          - Clean build artifacts and cache"
	@echo "make setup          - Initial setup (install hooks, create config)"
	@echo "make run            - Run Neutron CLI"
	@echo "make config         - Create default configuration file"

install:
	pip install -e .

install-dev:
	pip install -e ".[dev,docs]"
	pre-commit install

test:
	pytest tests/

test-cov:
	pytest tests/ --cov=neutron --cov-report=html --cov-report=term

lint:
	@echo "Running flake8..."
	flake8 neutron/
	@echo "Running pylint..."
	pylint neutron/
	@echo "Running mypy..."
	mypy neutron/

format:
	@echo "Formatting with black..."
	black neutron/ tests/
	@echo "Sorting imports with isort..."
	isort neutron/ tests/

format-check:
	black --check neutron/ tests/
	isort --check neutron/ tests/

clean:
	@echo "Cleaning build artifacts..."
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info/
	rm -rf .pytest_cache/
	rm -rf .mypy_cache/
	rm -rf htmlcov/
	rm -rf .coverage
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	find . -type f -name "*.pyo" -delete
	@echo "Cleaning output directories..."
	rm -rf neutron_output/
	rm -rf apk_extract/
	rm -rf apk_smali/

setup: install-dev config
	@echo "Setup complete! Run 'make help' for available commands"

run:
	python -m neutron.cli.main

run-help:
	python -m neutron.cli.main --help

run-example:
	python example_usage.py

config:
	@if [ ! -f neutron.yaml ]; then \
		cp neutron.yaml.example neutron.yaml; \
		echo "Created neutron.yaml - please customize for your environment"; \
	else \
		echo "neutron.yaml already exists"; \
	fi

# Docker support (optional)
docker-build:
	docker build -t neutron:latest .

docker-run:
	docker run -it --rm -v $(PWD):/workspace neutron:latest

# Documentation
docs:
	cd docs && make html

docs-serve:
	cd docs/_build/html && python -m http.server 8000
