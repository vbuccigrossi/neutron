#!/usr/bin/env python3

import sys
import os
import json
from typing import List, Dict, Callable

# Import our custom lib
sys.path.append(os.path.dirname(os.path.abspath("./cpp_module/build/lib/neutron.so")))
import neutron

# Vulnerability detection modules
def detect_taint_to_sink(result: neutron.NeutronDataflowResult) -> List[Dict]:
    """Detect tainted variables reaching unsafe sinks."""
    findings = []
    sinks = {"printf", "system", "strcpy", "memcpy"}  # Expand as needed
    for path in result.paths:
        for var, taints in path.taintVars.items():
            if any(t.value in {"USER", "SOCKET"} for t in taints):  # Check for risky taint
                for condition in path.conditions:
                    for sink in sinks:
                        if sink in condition:  # Simplified sink detection
                            findings.append({
                                "file": result.fileName,
                                "function": result.functionName,
                                "line": 0,  # TODO: Extract line from CFG or FreedPointerInfo
                                "severity": "HIGH",
                                "message": f"Tainted variable '{var}' may reach sink '{sink}'"
                            })
    return findings

def detect_use_after_free(result: neutron.NeutronDataflowResult) -> List[Dict]:
    """Detect use of pointers after being freed."""
    findings = []
    for path in result.paths:
        for ptr, free_info in path.freedPtrs.items():
            # Check if pointer is used after being freed (simplified check)
            for condition in path.conditions:
                if ptr in condition:  # Assumes condition strings might reference vars
                    findings.append({
                        "file": result.fileName,
                        "function": result.functionName,
                        "line": free_info.freedLine,
                        "severity": "CRITICAL",
                        "message": f"Potential use-after-free of '{ptr}' freed at line {free_info.freedLine}"
                    })
    return findings

VULN_MODULES: List[Callable[[neutron.NeutronDataflowResult], List[Dict]]] = [
    detect_taint_to_sink,
    detect_use_after_free,
]

def analyze_source(targets: List[str]) -> Dict:
    if isinstance(targets, str):
        targets = [targets]
    final_files = []
    include_dirs = set()
    
    for t in map(os.path.abspath, targets):
        if os.path.isdir(t):
            s, incs = scan_project_dir(t)
            final_files.extend(s)
            include_dirs.update(incs)
        else:
            final_files.append(t)
            include_dirs.add(os.path.dirname(t))

    clang_args = ["-I/usr/include", "-I/usr/local/include"] + [f"-I{inc}" for inc in include_dirs]
    all_findings = []

    for fpath in final_files:
        print(f"[INFO] Analyzing {fpath}")
        try:
            results = neutron.analyzeFile(fpath, clang_args)
            for result in results:
                func_name = result.functionName
                print(f"[INFO] Processed function {func_name} in {fpath}")
                
                # Run vulnerability detection modules
                for vuln_module in VULN_MODULES:
                    findings = vuln_module(result)
                    all_findings.extend(findings)

                # Optionally store raw path data for debugging
                for path in result.paths:
                    print(f"  Path {path.lastBlockID}: Taints={dict(path.taintVars)}, Freed={dict(path.freedPtrs)}")
        except Exception as e:
            print(f"[ERROR] Failed to analyze {fpath}: {e}")
            continue

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in all_findings:
        sev = f["severity"]
        severity_counts[sev] += 1

    return {
        "findings": all_findings,
        "summary": {
            "total_findings": len(all_findings),
            "severity_counts": severity_counts,
            "analyzed_files": final_files
        }
    }

def scan_project_dir(dir_path: str) -> tuple[List[str], List[str]]:
    source_exts = (".c", ".cpp")
    header_exts = (".h", ".hpp")
    source_files = []
    include_dirs = set()
    
    for root, _, files in os.walk(dir_path):
        include_dirs.add(root)
        for f in files:
            _, ext = os.path.splitext(f)
            if ext.lower() in source_exts:
                source_files.append(os.path.join(root, f))
            elif ext.lower() in header_exts:
                include_dirs.add(root)
    return source_files, list(include_dirs)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: ./source_analyzer.py <file_or_dir> [more...]")
        sys.exit(1)
    targets = sys.argv[1:]
    result = analyze_source(targets)
    with open("analysis_report.json", "w") as jf:
        json.dump(result, jf, indent=2)
    print("[INFO] Analysis complete -> analysis_report.json")
