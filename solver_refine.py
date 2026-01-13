# solver_refine.py
import os
import json
import importlib.util
from rich.console import Console
from z3 import Solver
import decompile
from detection_modules.base_module import DetectionModule

# For cool printing
console = Console()

def load_detection_modules(modules_dir="detection_modules"):
    """
    Dynamically load all detection modules from the specified directory.
    Modules must inherit from DetectionModule and end with '.py'.
    """
    modules = []
    modules_path = os.path.join(os.path.dirname(__file__), modules_dir)
    
    if not os.path.exists(modules_path):
        print(f"Warning: Modules directory '{modules_path}' not found.")
        return modules

    # Define the package name for relative imports
    package_name = "detection_modules"

    for filename in os.listdir(modules_path):
        if filename.endswith(".py") and filename != "__init__.py" and filename != "base_module.py":
            module_name = filename[:-3]  # Strip '.py'
            full_module_name = f"{package_name}.{module_name}"
            file_path = os.path.join(modules_path, filename)
            
            # Load the module dynamically
            spec = importlib.util.spec_from_file_location(full_module_name, file_path)
            module = importlib.util.module_from_spec(spec)
            module.__package__ = package_name  # Set package context for relative imports
            spec.loader.exec_module(module)
            
            # Find classes in the module that inherit from DetectionModule
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (isinstance(attr, type) and 
                    issubclass(attr, DetectionModule) and 
                    attr != DetectionModule):
                    try:
                        instance = attr()  # Instantiate the module
                        modules.append(instance)
                        print(f"Loaded module: {attr_name}")
                    except Exception as e:
                        print(f"Error instantiating {attr_name}: {e}")

    return modules


def analyze_and_refine_binary(binary_path, options):
    ghidra_data = decompile.analyze_binary(binary_path)
    options["binary_path"] = binary_path 
    modules = load_detection_modules()
    if not modules:
        print("No detection modules loaded. Analysis will be incomplete.")
    
    all_findings = []
    strings = True
    for func in ghidra_data.get("functions", []):
        solver = Solver()

        if not strings and options["strings"] is not None:
           options["strings"] = []
        else:
            options["strings"] = ghidra_data.get("strings", [])
            strings = False

        for mod in modules:
            mod.gather_constraints(solver, func, options)
        for mod in modules:
            new_issues = mod.check_feasibility(solver, func, options)
            all_findings.extend(new_issues)

    # Summarize findings
    severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for f in all_findings:
        sev = f.get("severity", "LOW")
        if sev in severity_counts:
            severity_counts[sev] += 1

    return {
        "findings": all_findings,
        "summary": {
            "analyzed_files": [binary_path],
            "total_findings": len(all_findings),
            "severity_counts": severity_counts
        },
        "functions": ghidra_data.get("functions", [])
    }


def analyze_dex(dex_path, options):
    """Analyze Dalvik bytecode for vulnerabilities and extract secrets"""
    import subprocess
    import os
    import base64
    import shutil
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    findings = []
    try:
        # Convert .dex to .jar
        jar_path = "temp.jar"
        subprocess.run(["d2j-dex2jar", dex_path, "-o", jar_path], check=True, capture_output=True, text=True)
        extract_dir = "temp_extract"
        shutil.rmtree(extract_dir, ignore_errors=True)
        os.makedirs(extract_dir, exist_ok=True)
        subprocess.run(["unzip", "-o", jar_path, "-d", extract_dir], check=True, capture_output=True, text=True)

        # Analyze .class files
        for root, _, files in os.walk(extract_dir):
            for file in files:
                if file.endswith(".class"):
                    class_path = os.path.join(root, file)
                    with open(class_path, "rb") as f:
                        content = f.read()
                        
                        # 1. Hardcoded Secrets (Base64 + Secret Extraction)
                        if b"Base64" in content:
                            finding = {
                                "file": dex_path,
                                "function": os.path.basename(class_path),
                                "address": "-",
                                "severity": "MEDIUM",
                                "message": f"Potential Base64 usage in {os.path.basename(class_path)}",
                                "vulnerability": "HardcodedSecrets"
                            }

                        # 2. Insecure Data Storage (SharedPreferences)
                        if b"android/content/SharedPreferences" in content:
                            findings.append({
                                "file": dex_path,
                                "function": os.path.basename(class_path),
                                "address": "-",
                                "severity": "MEDIUM",
                                "message": f"Potential use of SharedPreferences in {os.path.basename(class_path)} - check for sensitive data",
                                "vulnerability": "InsecureDataStorage"
                            })
                        
                        # 4. Insecure Communication (HTTP)
                        if b"http:" in content and b"https:" not in content:
                            findings.append({
                                "file": dex_path,
                                "function": os.path.basename(class_path),
                                "address": "-",
                                "severity": "HIGH",
                                "message": f"Potential insecure HTTP usage in {os.path.basename(class_path)}",
                                "vulnerability": "InsecureCommunication"
                            })
                        
                        # 5. Weak Cryptography (ECB mode)
                        if b"ECB" in content:
                            findings.append({
                                "file": dex_path,
                                "function": os.path.basename(class_path),
                                "address": "-",
                                "severity": "MEDIUM",
                                "message": f"Use of weak ECB mode cryptography in {os.path.basename(class_path)}",
                                "vulnerability": "WeakCryptography"
                            })
                        
                        # 6. Code Tampering Detection
                        if b"Debug.isDebuggerConnected" in content:
                            findings.append({
                                "file": dex_path,
                                "function": os.path.basename(class_path),
                                "address": "-",
                                "severity": "LOW",
                                "message": f"Debugger detection in {os.path.basename(class_path)}",
                                "vulnerability": "AntiTampering"
                            })
                        
                        # 7. Insecure Logging
                        if b"android/util/Log" in content:
                            findings.append({
                                "file": dex_path,
                                "function": os.path.basename(class_path),
                                "address": "-",
                                "severity": "MEDIUM",
                                "message": f"Potential insecure logging in {os.path.basename(class_path)}",
                                "vulnerability": "InsecureLogging"
                            })
                        
                        # 9. Injection Flaws (SQLite)
                        if b"android/database/sqlite" in content:
                            findings.append({
                                "file": dex_path,
                                "function": os.path.basename(class_path),
                                "address": "-",
                                "severity": "HIGH",
                                "message": f"Potential SQL injection risk in {os.path.basename(class_path)} - check raw queries",
                                "vulnerability": "InjectionFlaws"
                            })
                        
                        # 10. Deprecated/Insecure APIs (WebView JS)
                        if b"WebView" in content and b"setJavaScriptEnabled" in content:
                            findings.append({
                                "file": dex_path,
                                "function": os.path.basename(class_path),
                                "address": "-",
                                "severity": "HIGH",
                                "message": f"Potential insecure WebView JS enablement in {os.path.basename(class_path)}",
                                "vulnerability": "InsecureAPIs"
                            })

        # Cleanup
        os.remove(jar_path)
        shutil.rmtree(extract_dir, ignore_errors=True)
    except subprocess.CalledProcessError as e:
        console.print(f"[yellow]Dex analysis failed: {e.stderr}[/yellow]")
    except Exception as e:
        console.print(f"[yellow]Dex analysis incomplete: {e}[/yellow]")
    
    return {"findings": findings, "summary": {"analyzed_files": [dex_path], "total_findings": len(findings)}}


if __name__ == "__main__":
    # Example usage
    options = {}  # Add any options your modules might need
    result = analyze_and_refine_binary("test2.bin", options)
    with open("analysis_result.json", "w") as f:
        json.dump(result, f, indent=2)
    print(f"Analysis complete. Results written to 'analysis_result.json'")
