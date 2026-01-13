"""
Neutron setup script for installing the CLI.
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="neutron-scanner",
    version="2.0.0",
    author="Your Name",
    author_email="your.email@example.com",
    description="Advanced static security analysis framework",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/neutron",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.8",
    install_requires=[
        "click>=8.1.0",
        "rich>=13.0.0",
        "questionary>=2.0.0",
        "jinja2>=3.1.0",
        "tabulate>=0.9.0",
        "PyYAML>=6.0",
        "z3-solver>=4.12.0",
        "pycryptodome>=3.18.0",
    ],
    extras_require={
        "android": [
            "mobsfscan>=0.3.0",
            "frida-tools>=12.0.0",
        ],
        "dynamic": [
            "mitmproxy>=10.0.0",
        ],
        "dev": [
            "pytest>=7.3.0",
            "pytest-cov>=4.1.0",
            "black>=23.0.0",
            "mypy>=1.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "neutron=cli.main:main",
        ],
    },
    include_package_data=True,
    zip_safe=False,
)
