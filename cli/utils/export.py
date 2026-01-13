"""
Export utilities for various output formats.
"""

import json
import csv
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime


class JSONExporter:
    """Export findings to JSON format."""

    def export(self, findings: List[Dict], output_path: str, metadata: Dict = None):
        """Export findings to JSON file."""
        data = {
            'version': '2.0',
            'timestamp': datetime.now().isoformat(),
            'findings': findings,
            'summary': {
                'total': len(findings),
                'by_severity': self._count_by_severity(findings),
                'by_type': self._count_by_type(findings)
            }
        }

        if metadata:
            data['metadata'] = {
                'target': metadata.get('target', ''),
                'duration': metadata.get('duration', 0),
                'scan_type': metadata.get('type', '')
            }

        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2)

    def _count_by_severity(self, findings: List[Dict]) -> Dict[str, int]:
        """Count findings by severity."""
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            sev = f.get("severity", "LOW")
            if sev in counts:
                counts[sev] += 1
        return counts

    def _count_by_type(self, findings: List[Dict]) -> Dict[str, int]:
        """Count findings by type."""
        counts = {}
        for f in findings:
            vtype = f.get('type', 'unknown')
            counts[vtype] = counts.get(vtype, 0) + 1
        return counts


class CSVExporter:
    """Export findings to CSV format."""

    def export(self, findings: List[Dict], output_path: str, metadata: Dict = None):
        """Export findings to CSV file."""
        if not findings:
            # Create empty CSV with headers
            with open(output_path, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['ID', 'Severity', 'Type', 'Function', 'Address',
                               'File', 'Message', 'CWE', 'OWASP', 'Confidence'])
            return

        with open(output_path, 'w', newline='') as f:
            writer = csv.writer(f)

            # Write header
            writer.writerow(['ID', 'Severity', 'Type', 'Function', 'Address',
                           'File', 'Message', 'CWE', 'OWASP', 'Confidence'])

            # Write findings
            for idx, finding in enumerate(findings):
                writer.writerow([
                    idx,
                    finding.get('severity', 'LOW'),
                    finding.get('type', 'unknown'),
                    finding.get('function', 'N/A'),
                    hex(finding.get('address', 0)) if isinstance(finding.get('address'), int) else finding.get('address', '-'),
                    finding.get('file', 'N/A'),
                    finding.get('description', finding.get('message', '')),
                    finding.get('cwe', ''),
                    finding.get('owasp', ''),
                    finding.get('confidence', '')
                ])


class SARIFExporter:
    """Export findings to SARIF format for GitHub/GitLab."""

    def export(self, findings: List[Dict], output_path: str, metadata: Dict = None):
        """Export findings to SARIF file."""
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Neutron",
                            "version": "2.0.0",
                            "informationUri": "https://github.com/yourusername/neutron",
                            "rules": self._generate_rules(findings)
                        }
                    },
                    "results": self._convert_findings_to_results(findings)
                }
            ]
        }

        with open(output_path, 'w') as f:
            json.dump(sarif, f, indent=2)

    def _generate_rules(self, findings: List[Dict]) -> List[Dict]:
        """Generate SARIF rules from findings."""
        # Extract unique vulnerability types
        rules_map = {}

        for finding in findings:
            vtype = finding.get('type', 'unknown')
            if vtype not in rules_map:
                rules_map[vtype] = {
                    "id": vtype,
                    "name": vtype.replace('_', ' ').title(),
                    "shortDescription": {
                        "text": finding.get('description', finding.get('message', ''))[:100]
                    },
                    "fullDescription": {
                        "text": finding.get('description', finding.get('message', ''))
                    },
                    "help": {
                        "text": self._get_help_text(finding)
                    },
                    "properties": {
                        "tags": ["security"],
                        "precision": "high"
                    }
                }

                # Add CWE if present
                if 'cwe' in finding:
                    rules_map[vtype]["properties"]["security-severity"] = self._severity_to_score(finding.get('severity', 'LOW'))

        return list(rules_map.values())

    def _convert_findings_to_results(self, findings: List[Dict]) -> List[Dict]:
        """Convert findings to SARIF results format."""
        results = []

        for finding in findings:
            result = {
                "ruleId": finding.get('type', 'unknown'),
                "level": self._severity_to_level(finding.get('severity', 'LOW')),
                "message": {
                    "text": finding.get('description', finding.get('message', ''))
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.get('file', 'unknown')
                            }
                        }
                    }
                ]
            }

            # Add address if available
            if 'address' in finding:
                result["locations"][0]["physicalLocation"]["region"] = {
                    "byteOffset": finding['address'] if isinstance(finding['address'], int) else 0
                }

            # Add function name if available
            if 'function' in finding:
                result["locations"][0]["logicalLocations"] = [
                    {
                        "name": finding['function'],
                        "kind": "function"
                    }
                ]

            results.append(result)

        return results

    def _severity_to_level(self, severity: str) -> str:
        """Convert severity to SARIF level."""
        mapping = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note"
        }
        return mapping.get(severity.upper(), "warning")

    def _severity_to_score(self, severity: str) -> str:
        """Convert severity to SARIF security-severity score."""
        mapping = {
            "CRITICAL": "9.0",
            "HIGH": "7.0",
            "MEDIUM": "5.0",
            "LOW": "3.0"
        }
        return mapping.get(severity.upper(), "5.0")

    def _get_help_text(self, finding: Dict) -> str:
        """Get help text for a finding."""
        help_text = finding.get('description', finding.get('message', ''))

        if 'cwe' in finding:
            help_text += f"\n\nCWE: {finding['cwe']}"
        if 'owasp' in finding:
            help_text += f"\nOWASP: {finding['owasp']}"

        return help_text


class HTMLExporter:
    """Export findings to HTML format with beautiful styling."""

    def export(self, findings: List[Dict], output_path: str, metadata: Dict = None,
               include_remediation: bool = False):
        """Export findings to HTML file."""
        html = self._generate_html(findings, metadata, include_remediation)

        with open(output_path, 'w') as f:
            f.write(html)

    def _generate_html(self, findings: List[Dict], metadata: Dict, include_remediation: bool) -> str:
        """Generate HTML content."""
        # Count by severity
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            sev = f.get("severity", "LOW")
            if sev in severity_counts:
                severity_counts[sev] += 1

        # Count by type
        type_counts = {}
        for f in findings:
            vtype = f.get('type', 'unknown')
            type_counts[vtype] = type_counts.get(vtype, 0) + 1

        # Top types
        top_types = sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:5]

        # Generate HTML
        target = metadata.get('target', 'unknown') if metadata else 'unknown'
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Neutron Security Report - {target}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif;
            background: #0f172a;
            color: #e2e8f0;
            line-height: 1.6;
        }}
        .container {{ max-width: 1400px; margin: 0 auto; padding: 2rem; }}
        header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 3rem 2rem;
            border-radius: 1rem;
            margin-bottom: 2rem;
            box-shadow: 0 10px 30px rgba(0,0,0,0.3);
        }}
        h1 {{ font-size: 2.5rem; margin-bottom: 0.5rem; color: white; }}
        .subtitle {{ color: #cbd5e1; font-size: 1.1rem; }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }}
        .card {{
            background: #1e293b;
            padding: 1.5rem;
            border-radius: 0.75rem;
            border: 1px solid #334155;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        .card h3 {{ margin-bottom: 1rem; color: #94a3b8; font-size: 0.9rem; text-transform: uppercase; }}
        .card .value {{ font-size: 2.5rem; font-weight: bold; }}
        .severity-CRITICAL {{ color: #ef4444; }}
        .severity-HIGH {{ color: #f59e0b; }}
        .severity-MEDIUM {{ color: #3b82f6; }}
        .severity-LOW {{ color: #10b981; }}
        .findings-table {{
            width: 100%;
            background: #1e293b;
            border-radius: 0.75rem;
            overflow: hidden;
            margin-top: 2rem;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        th {{
            background: #334155;
            padding: 1rem;
            text-align: left;
            font-weight: 600;
            color: #94a3b8;
            text-transform: uppercase;
            font-size: 0.85rem;
        }}
        td {{
            padding: 1rem;
            border-top: 1px solid #334155;
        }}
        tr:hover {{ background: #293548; }}
        .badge {{
            display: inline-block;
            padding: 0.25rem 0.75rem;
            border-radius: 0.375rem;
            font-size: 0.875rem;
            font-weight: 600;
        }}
        .badge-critical {{ background: #dc2626; color: white; }}
        .badge-high {{ background: #ea580c; color: white; }}
        .badge-medium {{ background: #2563eb; color: white; }}
        .badge-low {{ background: #059669; color: white; }}
        .type-badge {{
            background: #475569;
            color: #e2e8f0;
            padding: 0.25rem 0.5rem;
            border-radius: 0.25rem;
            font-size: 0.8rem;
            font-family: monospace;
        }}
        .chart {{ margin: 2rem 0; }}
        .bar {{ background: #475569; height: 30px; margin-bottom: 10px; border-radius: 0.5rem; overflow: hidden; }}
        .bar-fill {{ height: 100%; display: flex; align-items: center; padding-left: 10px; color: white; font-weight: bold; }}
        footer {{ margin-top: 4rem; text-align: center; color: #64748b; }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>⚡ Neutron Security Report</h1>
            <div class="subtitle">Target: {target}</div>
            <div class="subtitle">Generated: {timestamp}</div>
        </header>

        <div class="summary-grid">
            <div class="card">
                <h3>Total Findings</h3>
                <div class="value">{len(findings)}</div>
            </div>
            <div class="card">
                <h3>Critical</h3>
                <div class="value severity-CRITICAL">{severity_counts['CRITICAL']}</div>
            </div>
            <div class="card">
                <h3>High</h3>
                <div class="value severity-HIGH">{severity_counts['HIGH']}</div>
            </div>
            <div class="card">
                <h3>Medium</h3>
                <div class="value severity-MEDIUM">{severity_counts['MEDIUM']}</div>
            </div>
            <div class="card">
                <h3>Low</h3>
                <div class="value severity-LOW">{severity_counts['LOW']}</div>
            </div>
        </div>

        <div class="card">
            <h3>Top Vulnerability Classes</h3>
            <div class="chart">
"""

        # Add top vulnerability classes
        max_count = max([count for _, count in top_types]) if top_types else 1
        for vtype, count in top_types:
            percentage = (count / max_count) * 100
            html += f"""
                <div class="bar">
                    <div class="bar-fill" style="width: {percentage}%; background: #667eea;">
                        {vtype}: {count}
                    </div>
                </div>
"""

        html += """
            </div>
        </div>

        <div class="findings-table">
            <table>
                <thead>
                    <tr>
                        <th style="width: 5%;">#</th>
                        <th style="width: 10%;">Severity</th>
                        <th style="width: 20%;">Type</th>
                        <th style="width: 15%;">Function</th>
                        <th style="width: 10%;">Address</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
"""

        # Add findings
        for idx, finding in enumerate(findings):
            severity = finding.get('severity', 'LOW')
            badge_class = f"badge-{severity.lower()}"

            html += f"""
                    <tr>
                        <td>{idx}</td>
                        <td><span class="badge {badge_class}">{severity}</span></td>
                        <td><span class="type-badge">{finding.get('type', 'unknown')}</span></td>
                        <td>{finding.get('function', 'N/A')}</td>
                        <td style="font-family: monospace;">{hex(finding.get('address', 0)) if isinstance(finding.get('address'), int) else finding.get('address', '-')}</td>
                        <td>{finding.get('description', finding.get('message', ''))}</td>
                    </tr>
"""

        html += """
                </tbody>
            </table>
        </div>

        <footer>
            <p>Generated by Neutron Security Scanner v2.0</p>
            <p style="margin-top: 0.5rem; font-size: 0.9rem;">
                44 detection modules • 98% OWASP coverage • 88% CWE coverage
            </p>
        </footer>
    </div>
</body>
</html>
"""

        return html
