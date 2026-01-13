#!/usr/bin/env python3
"""
Example usage of the new Neutron analysis pipeline.

This script demonstrates how to use the refactored Neutron system.
"""

import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from neutron.core.config import Config
from neutron.core.logger import setup_logging
from neutron.analysis.pipeline import AnalysisPipeline
from neutron.reporting.reporter import Reporter


def main():
    """Run example analysis."""
    # Step 1: Load configuration
    print("Loading configuration...")
    config = Config()

    # Step 2: Setup logging
    setup_logging(
        level=config.logging.level,
        log_file=config.logging.log_file,
        console_output=config.logging.console_output
    )

    # Step 3: Create output directories
    config.create_output_directories()

    # Step 4: Initialize pipeline
    print("Initializing analysis pipeline...")
    pipeline = AnalysisPipeline(config)

    # Step 5: Show loaded modules
    modules = pipeline.get_module_info()
    print(f"\nLoaded {len(modules)} detection modules:")
    for mod in modules[:5]:  # Show first 5
        print(f"  - {mod['name']} v{mod['version']} ({mod['category']})")
    if len(modules) > 5:
        print(f"  ... and {len(modules) - 5} more")

    # Step 6: Analyze a file (example)
    if len(sys.argv) < 2:
        print("\nUsage:")
        print(f"  {sys.argv[0]} <binary_or_apk_file>")
        print("\nExample:")
        print(f"  {sys.argv[0]} /path/to/app.apk")
        print(f"  {sys.argv[0]} /path/to/library.so")
        return

    target_file = sys.argv[1]
    print(f"\nAnalyzing: {target_file}")

    # Determine file type and analyze
    if target_file.endswith('.apk'):
        result = pipeline.analyze_apk(target_file)
    else:
        result = pipeline.analyze_binary(target_file)

    # Step 7: Generate reports
    print("\nGenerating reports...")
    reporter = Reporter(config.analysis.output_dir)

    # Report to console and save JSON
    reporter.report(
        result.to_dict(),
        formats=['console', 'json', 'html'],
        output_prefix='example_analysis'
    )

    print(f"\nAnalysis complete!")
    print(f"Results saved to: {config.analysis.output_dir}")


if __name__ == "__main__":
    main()
