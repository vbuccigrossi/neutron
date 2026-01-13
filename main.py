#!/usr/bin/env python3
import cmd
import os
import argparse
import shlex
import subprocess
import glob
import shutil
import re
import json
import time
import requests
from pathlib import Path
from rich.console import Console
from rich.table import Table
from post_analysis.source_code_mapper import SourceCodeMapper
from post_analysis.rop_gadget_finder import RopGadgetFinder

# Import the advanced pipeline function
from solver_refine import analyze_and_refine_binary, analyze_dex

console = Console()

class NeutronCLI(cmd.Cmd):
    intro = "Welcome to Neutron - Static Analysis Framework\nType 'help' or '?' for commands.\n"
    prompt = "(neutron) "

    def __init__(self):
        super().__init__()
        self.binary_path = None
        self.source_path = None
        self.finder = None
        self.apk_dir = None
        self.dex_files = []
        self.so_files = []
        self.options = {
            "graph": False,
            "verbose": False,
            "symbols": None,
            "source": None,
            "min_severity": None
        }
        self.result = None
        self.commands = {}
        self.commands["manifest"] = "Analyze AndroidManifest.xml"

    def do_set(self, arg):
        """Set the binary or APK to analyze"""
        args = arg.split()
        if len(args) < 2 or args[0] != "binary":
            console.print("[red]Usage: set binary /path/to/file[/red]")
            return
        
        binary_path = args[1]
        if not os.path.exists(binary_path):
            console.print(f"[red]Error: File {binary_path} does not exist[/red]")
            return
        
        self.binary_path = binary_path
        self.apk_dir = None
        self.dex_files = []
        self.so_files = []
        
        if binary_path.endswith(".apk"):
            extract_dir = "/mnt/hgfs/neutron/apk_extract"
            shutil.rmtree(extract_dir, ignore_errors=True)
            os.makedirs(extract_dir, exist_ok=True)
            
            # Clear old apk_smali directory
            smali_dir = "apk_smali"
            shutil.rmtree(smali_dir, ignore_errors=True)
            
            unzip_output = subprocess.run(["unzip", "-o", binary_path, "-d", extract_dir], capture_output=True, text=True)
            console.print(f"Extracting to: [green]{extract_dir}[/green]")
            console.print(f"Unzip output:\n{unzip_output.stdout}")
            
            extracted_files = os.listdir(extract_dir)
            console.print(f"Files in {extract_dir}: {extracted_files}")
            self.apk_dir = extract_dir
            
            for root, _, files in os.walk(extract_dir):
                for file in files:
                    file_path = os.path.join(root, file)
                    if file.endswith(".dex"):
                        self.dex_files.append(file_path)
                    elif file.endswith(".so"):
                        self.so_files.append(file_path)
            
            console.print(f"APK set: [green]{binary_path}[/green], extracted to [green]{extract_dir}[/green]")
            console.print(f"Found {len(self.dex_files)} .dex files and {len(self.so_files)} .so files")
            self.source_path = os.path.dirname(binary_path)
            console.print(f"Source directory set to: [green]{self.source_path}[/green]")
        else:
            console.print(f"Binary set: [green]{binary_path}[/green]")
               
    def do_options(self, arg):
        """Set analysis options: options [graph|verbose] [value]"""
        args = arg.split()
        if not args:
            console.print("Current options:", self.options)
            return
        if len(args) < 2:
            console.print("[red]Usage: options [graph|verbose] [value][/red]")
            return
        
        opt, val = args[0], args[1]
        if opt in ["graph", "verbose"]:
            self.options[opt] = val.lower() in ["true", "1", "yes"]
        else:
            console.print(f"[red]Unknown option: {opt}[/red]")
            return
        console.print(f"Set [bold]{opt}[/bold] to [green]{val}[/green]")

    def do_filter(self, arg):
        """Set minimum severity filter: filter [LOW|MEDIUM|HIGH|CRITICAL|NONE]"""
        severity_levels = {"LOW": 3, "MEDIUM": 2, "HIGH": 1, "CRITICAL": 0, "NONE": None}
        arg = arg.strip().upper()
        if arg not in severity_levels:
            console.print("[red]Usage: filter [LOW|MEDIUM|HIGH|CRITICAL|NONE][/red]")
            return
        self.options["min_severity"] = arg if arg != "NONE" else None
        console.print(f"Severity filter set to: [green]{self.options['min_severity'] or 'NONE'}[/green]")
        if self.result:
            console.print("\n[bold green]Updating displayed results with new filter...[/bold green]")
            self._print_result(self.result)

    def do_show(self, arg):
        """Show current settings or results: show [binary|options|result]"""
        if arg == "binary":
            console.print(f"Binary: [green]{self.binary_path}[/green]")
        elif arg == "options":
            console.print("Options:", self.options)
        elif arg == "result":
            if self.result:
                self._print_result(self.result)
            else:
                console.print("[yellow]No analysis result yet. Run 'analyze' first.[/yellow]")
        else:
            console.print("[red]Usage: show [binary|options|result][/red]")


    def do_analyze(self, arg):
        """Analyze the set binary or APK's native libraries and Dalvik bytecode"""
        if not self.binary_path:
            console.print("[red]Error: No binary or APK set. Use 'set binary /path/to/file' first.[/red]")
            return
        
        all_findings = []  # For combined .dex findings
        analyzed_files = []  # For summary
        so_map = {}  # Map to store findings per .so file
        
        # APK with native libraries and/or Dalvik bytecode
        if self.apk_dir:
            console.print(f"\nAnalyzing APK [green]{self.binary_path}[/green] with advanced pipeline...\n")
            
            # Analyze .so files if present
            if self.so_files:
                console.print("Analyzing native libraries...")
                for so in self.so_files:
                    console.print(f"Analyzing native library [green]{so}[/green]")
                    try:
                        self.finder = RopGadgetFinder(so)
                        result = analyze_and_refine_binary(so, self.options)
                        if isinstance(result, dict) and "findings" in result:
                            findings = result["findings"]
                        elif isinstance(result, list):
                            findings = result
                            result = {"findings": findings, "summary": {"analyzed_files": [so], "total_findings": len(findings)}}
                        else:
                            console.print(f"[red]Error: Unexpected result format from analysis of {so}[/red]")
                            result = {"findings": [], "summary": {"analyzed_files": [so], "total_findings": 0}}
                            findings = []
                        if self.source_path and findings:
                            try:
                                mapper = SourceCodeMapper(so, self.source_path)
                                findings = [mapper.enhance_finding(f) for f in findings]
                            except Exception as e:
                                console.print(f"[red]Error enhancing findings for {so}: {e}[/red]")
                        # Store findings for this .so file
                        so_map[so] = {"findings": findings, "summary": result["summary"]}
                        all_findings.extend(findings)  # Still add to all_findings for total count
                        analyzed_files.append(so)
                    except Exception as e:
                        console.print(f"[red]Error analyzing {so}: {e}[/red]")
                        so_map[so] = {"findings": [], "summary": {"analyzed_files": [so], "total_findings": 0}}
            
            # Analyze .dex files if present
            if self.dex_files:
                console.print("Analyzing Dalvik bytecode...")
                for dex in self.dex_files:
                    console.print(f"Analyzing Dalvik file [green]{dex}[/green]")
                    try:
                        result = analyze_dex(dex, self.options)
                        if isinstance(result, dict) and "findings" in result:
                            findings = result["findings"]
                        elif isinstance(result, list):
                            findings = result
                            result = {"findings": findings, "summary": {"analyzed_files": [dex], "total_findings": len(findings)}}
                        else:
                            console.print(f"[red]Error: Unexpected result format from analysis of {dex}[/red]")
                            result = {"findings": [], "summary": {"analyzed_files": [dex], "total_findings": 0}}
                            findings = []
                        all_findings.extend(findings)
                        analyzed_files.append(dex)
                    except Exception as e:
                        console.print(f"[red]Error analyzing {dex}: {e}[/red]")
            
            self.result = {
                "findings": all_findings,
                "summary": {"analyzed_files": analyzed_files, "total_findings": len(all_findings)}
            }
        
        # Standalone binary (non-APK)
        else:
            console.print(f"\nAnalyzing binary [green]{self.binary_path}[/green] with advanced pipeline...\n")
            self.result = analyze_and_refine_binary(self.binary_path, self.options)
            if isinstance(self.result, dict) and "findings" in self.result:
                findings = self.result["findings"]
            elif isinstance(self.result, list):
                findings = self.result
                self.result = {"findings": findings, "summary": {"analyzed_files": [self.binary_path], "total_findings": len(findings)}}
            else:
                console.print("[red]Error: Unexpected result format from analysis.[/red]")
                self.result = {"findings": [], "summary": {"analyzed_files": [self.binary_path], "total_findings": 0}}
                findings = []
            if self.source_path and findings:
                try:
                    mapper = SourceCodeMapper(self.binary_path, self.source_path)
                    self.result["findings"] = [mapper.enhance_finding(f) for f in findings]
                except Exception as e:
                    console.print(f"[red]Error enhancing findings with source info: {e}[/red]")
        
        console.print("[bold green]Analysis Complete![/bold green]")
        
        # Print results
        if self.apk_dir:
            # Print separate tables for each .so file
            if self.so_files:
                for so, data in so_map.items():
                    console.print(f"\n[bold cyan]Findings for native library: {so}[/bold cyan]")
                    self._print_result(data)  # Print table for this .so file
            
            # Print combined .dex findings
            if self.dex_files:
                console.print(f"\n[bold cyan]Findings for Dalvik bytecode in APK: {self.binary_path}[/bold cyan]")
                self._print_apk_result(self.result)
        else:
            self._print_result(self.result)
        
        # Graph generation (unchanged)
        if self.options["graph"]:
            console.print("Generating graph (optional)...")
            try:
                generate_graph(self.result)
                console.print("[green]Graph saved as vuln_graph.png[/green]")
            except NameError:
                console.print("[yellow]Graph generation not implemented yet.[/yellow]")
            except Exception as e:
                console.print(f"[red]Error generating graph: {e}[/red]")
    


    def do_smali(self, arg):
        """Disassemble APK to Smali and analyze for specific vulnerabilities"""
        if not self.apk_dir or not self.binary_path.endswith(".apk"):
            console.print("[red]Error: Set an APK first with 'set binary /path/to/apk'[/red]")
            return
        
        console.print(f"\nAnalyzing Smali code from APK [green]{self.binary_path}[/green]...\n")
        smali_dir = "apk_smali"
        if not os.path.exists(smali_dir):
            try:
                result = subprocess.run(["apktool", "d", "-f", self.binary_path, "-o", smali_dir], capture_output=True, text=True, check=True)
                console.print(result.stdout)
            except subprocess.CalledProcessError as e:
                console.print(f"[yellow]Full decode failed: {e.stderr}[/yellow]")
                console.print("[yellow]Attempting decode without resources...[/yellow]")
                try:
                    result = subprocess.run(["apktool", "d", "-f", "--no-res", self.binary_path, "-o", smali_dir], capture_output=True, text=True, check=True)
                    console.print(result.stdout)
                except subprocess.CalledProcessError as e:
                    console.print(f"[red]Error disassembling APK: {e.stderr}[/red]")
                    return
        
        smali_files = []
        findings = []
        
        # Patterns
        base64_pattern = r"^[A-Za-z0-9+/]{40,}[=]{0,2}$"  # Stricter: no spaces/slashes
        secret_value_pattern = r"[A-Za-z0-9+/=_\-]{16,}"
        
        secret_keywords = {r"\bpassword\b", r"\bpasswd\b", r"\bsecret\b", r"\bapikey\b", r"\bapi_key\b", r"\bprivatekey\b", r"\bprivate_key\b", r"\bauth_token\b", r"\bsession_key\b"}
        weak_crypto = {"MD5", "SHA1", "DES", "ECB"}  # Exclude OAEP, PKCS1
        
        # Manifest analysis (unchanged)
        manifest_path = os.path.join(smali_dir, "AndroidManifest.xml")
        if os.path.exists(manifest_path):
            with open(manifest_path, "r") as f:
                manifest = f.read()
                if 'android:debuggable="true"' in manifest:
                    findings.append({"file": manifest_path, "function": "N/A", "address": "-", "severity": "HIGH", "message": "App is debuggable", "vulnerability": "PrivilegeEscalation"})
                if 'android:exported="true"' in manifest and 'android:permission' not in manifest:
                    findings.append({"file": manifest_path, "function": "N/A", "address": "-", "severity": "MEDIUM", "message": "Exported component without permission", "vulnerability": "PrivilegeEscalation"})
        
        for root, _, files in os.walk(smali_dir):
            for file in files:
                if file.endswith(".smali"):
                    smali_path = os.path.join(root, file)
                    smali_files.append(smali_path)
                    with open(smali_path, "r", encoding="utf-8") as f:
                        content = f.read()
                        lines = content.splitlines()
                        
                        # Base64: Stricter pattern + encoding check
                        if "Ljava/util/Base64" in content or "base64" in content.lower():
                            for i, line in enumerate(lines):
                                if "const-string" in line and i+5 < len(lines) and any("invoke-" in lines[j] for j in range(i+1, i+6)):
                                    string_val = line.split('"')[1]
                                    if re.match(base64_pattern, string_val) and not "/" in string_val:
                                        findings.append({"file": smali_path, 
                                                         "function": os.path.basename(smali_path).replace(".smali", ""), 
                                                         "address": f"Line {i+1}", 
                                                         "severity": "MEDIUM", 
                                                         "message": f"Potential Base64-encoded secret: {string_val}", 
                                                         "vulnerability": "HardcodedSecrets"})
                        
                        # SharedPreferences (unchanged)
                        if "Landroid/content/SharedPreferences" in content:
                            for i, line in enumerate(lines):
                                if "const-string" in line and "invoke-interface" in lines[i+1:i+3] and "putString" in " ".join(lines[i+1:i+3]):
                                    string_val = line.split('"')[1]
                                    findings.append({"file": smali_path, 
                                                     "function": os.path.basename(smali_path).replace(".smali", ""), 
                                                     "address": f"Line {i+1}", 
                                                     "severity": "HIGH", 
                                                     "message": f"Sensitive data in SharedPreferences: {string_val}", 
                                                     "vulnerability": "InsecureDataStorage"})
                        
                        # HTTP: Exclude Apache XML unless WhatsApp-specific
                        if "http:" in content and "https:" not in content:
                            for i, line in enumerate(lines):
                                if "const-string" in line and "http:" in line and i+5 < len(lines) and any("invoke-virtual" in lines[j] for j in range(i+1, i+6)):
                                    if "org/apache/xml/" in smali_path and not any("com/whatsapp/" in lines[j] for j in range(i-10, i+10)):
                                        continue
                                    findings.append({"file": smali_path, 
                                                     "function": os.path.basename(smali_path).replace(".smali", ""), 
                                                     "address": f"Line {i+1}", 
                                                     "severity": "HIGH", 
                                                     "message": "Insecure HTTP usage in network call", 
                                                     "vulnerability": "InsecureCommunication"})
                        
                        # Weak Crypto: Stricter set
                        if "Ljavax/crypto/" in content or "Ljava/security/MessageDigest" in content:
                            for i, line in enumerate(lines):
                                if "const-string" in line and i+10 < len(lines):
                                    string_val = line.split('"')[1]
                                    if any(wc in string_val for wc in weak_crypto) and ("Ljavax/crypto/Cipher" in " ".join(lines[i:i+10]) or "SecretKey" in " ".join(lines[i:i+10])):
                                        findings.append({"file": smali_path, 
                                                         "function": os.path.basename(smali_path).replace(".smali", ""), 
                                                         "address": f"Line {i+1}", 
                                                         "severity": "MEDIUM", 
                                                         "message": f"Weak cryptography in encryption: {string_val}", 
                                                         "vulnerability": "WeakCryptography"})
                        
                        # Debugger (unchanged)
                        if "isDebuggerConnected" in content:
                            findings.append({"file": smali_path, 
                                             "function": os.path.basename(smali_path).replace(".smali", ""), 
                                             "address": "-", 
                                             "severity": "LOW", 
                                             "message": "Debugger detection detected", 
                                             "vulnerability": "AntiTampering"})
                        
                        # Runtime.exec (unchanged)
                        if "invoke-virtual" in content and "Ljava/lang/Runtime;->exec" in content:
                            findings.append({"file": smali_path, 
                                             "function": os.path.basename(smali_path).replace(".smali", ""), 
                                             "address": "-", 
                                             "severity": "HIGH", 
                                             "message": "Potential command injection via Runtime.exec", 
                                             "vulnerability": "InjectionFlaws"})
                        
                        # Parcel.read: Exclude Stubs, require ObjectInputStream
                        if "Landroid/os/Parcel;->read" in content:
                            if "Stub" in smali_path or "Proxy" in smali_path:
                                continue
                            for i, line in enumerate(lines):
                                if "Landroid/os/Parcel;->read" in line and i+5 < len(lines) and any("invoke-virtual" in lines[j] for j in range(i+1, i+6)) and "Ljava/io/ObjectInputStream" in content:
                                    findings.append({"file": smali_path, 
                                                     "function": os.path.basename(smali_path).replace(".smali", ""), 
                                                     "address": f"Line {i+1}", 
                                                     "severity": "MEDIUM", 
                                                     "message": "Potential deserialization vuln with dynamic input", 
                                                     "vulnerability": "InjectionFlaws"})
                        
                        # Native libs (unchanged)
                        if "Ljava/lang/System;->loadLibrary" in content:
                            findings.append({"file": smali_path, 
                                             "function": os.path.basename(smali_path).replace(".smali", ""), 
                                             "address": "-", 
                                             "severity": "MEDIUM", 
                                             "message": "Loads native library - check .so for vulnerabilities", 
                                             "vulnerability": "NativeCodeDependency"})
                        
                        # strcmp (unchanged)
                        if "invoke-static" in content and "strcmp" in content:
                            findings.append({"file": smali_path, 
                                             "function": os.path.basename(smali_path).replace(".smali", ""), 
                                             "address": "-", 
                                             "severity": "LOW", 
                                             "message": "Native string comparison - potential tampering check", 
                                             "vulnerability": "AntiTampering"})
                        
                        # Logs (unchanged)
                        if "Landroid/util/Log;" in content:
                            for i, line in enumerate(lines):
                                if "const-string" in line and "invoke-static" in lines[i+1:i+3] and "Log" in " ".join(lines[i+1:i+3]):
                                    string_val = line.split('"')[1]
                                    findings.append({"file": smali_path, 
                                                     "function": os.path.basename(smali_path).replace(".smali", ""), 
                                                     "address": f"Line {i+1}", 
                                                     "severity": "MEDIUM", 
                                                     "message": f"Potential sensitive data logged: {string_val}", 
                                                     "vulnerability": "CodeQuality"})
                        
                        # Hardcoded Secrets: Filter logs/errors
                        for i, line in enumerate(lines):
                            if "const-string" in line:
                                try:
                                    string_val = line.split('"')[1]
                                    if not string_val or len(string_val) < 16:
                                        continue
                                    string_lower = string_val.lower()
                                    has_secret = any(re.search(kw, string_lower) for kw in secret_keywords)
                                    looks_like_value = re.match(secret_value_pattern, string_val)
                                    if has_secret and looks_like_value:
                                        if not re.match(r"^(get|set|m[A-Z]|on[A-Z]|[A-Z][a-z]+(Fragment|Activity|Service|Receiver|Adapter|View|Listener|Handler|Manager))", string_val) and \
                                           not string_val.endswith(("Impl", "Adapter", "View", "Listener", "Handler", "Manager", "Type", "Options", "Event", "EditText", "State", "Result")) and \
                                           not re.match(r"^[A-Z_]+$", string_val) and \
                                           not re.match(r"^(com|org|android|x)\.", string_val) and \
                                           not re.match(r"https?://", string_val) and \
                                           not (re.search(r"(log|error|invalid\s+)", string_lower) and not re.match(secret_value_pattern, string_val)):
                                            is_base64 = re.match(base64_pattern, string_val)
                                            severity = "HIGH" if is_base64 else "MEDIUM"
                                            findings.append({"file": smali_path, 
                                                             "function": os.path.basename(smali_path).replace(".smali", ""), 
                                                             "address": f"Line {i+1}", 
                                                             "severity": severity, 
                                                             "message": f"Hardcoded sensitive string: {string_val}", 
                                                             "vulnerability": "HardcodedSecrets", 
                                                             "secret": string_val})
                                except IndexError:
                                    continue
        
        self.result = {"findings": findings, "summary": {"analyzed_files": [self.apk_dir], "total_findings": len(findings)}}
        console.print(f"[bold green]Smali Analysis Complete! Found {len(findings)} significant findings.[/bold green]")
        self._print_apk_result(self.result)
        self.integrate_mobsf()
       
                  
    def integrate_mobsf(self):
        """Run MobSF analysis on decompiled Smali and merge findings"""
        # Check if mobsfscan is installed
        if not shutil.which("mobsfscan"):
            console.print("[yellow]MobSF not found. Install with 'pip install mobsfscan'[/yellow]")
            return

        # Check if Smali directory exists
        smali_dir = "./apk_smali"
        if not os.path.exists(smali_dir):
            console.print("[red]Error: Smali directory not found. Run 'smali' first.[/red]")
            return

        # Check if problematic exists
        prob_file = "./apk_smali/original/AndroidManifest.xml"
        if os.path.exists(smali_dir):
            os.remove(prob_file)

        console.print(f"\nRunning MobSF analysis on Smali dir [green]{smali_dir}[/green]...\n")
        try:
            # Run mobsfscan on the Smali directory with JSON output
            result = subprocess.run(
                ["mobsfscan", smali_dir,"--rules", "./custom_rules/semgrep-rules-android-security/rules/",  "--json"],
                capture_output=True,
                text=True,
                #check=True
            )

            # Extract the full JSON object using regex
            json_match = re.search(r'\{.*\}', result.stdout, re.DOTALL)
            if not json_match:
                console.print("[red]No JSON found in MobSF output.[/red]")
                return
            json_output = json_match.group(0)

            # Parse the extracted JSON
            mobsf_data = json.loads(json_output)
            mobsf_findings = mobsf_data.get("results", {})

            # Merge findings into the result set
            total_findings_added = 0
            results = {"findings": [], "summary": {"analyzed_files": [smali_dir], "total_findings": 0}}
            for vuln_id, vuln_data in mobsf_findings.items():
                for file_entry in vuln_data.get("files", []):
                    results["findings"].append({
                        "file": file_entry.get("file_path", "N/A"),
                        "function": "N/A",
                        "address": ", ".join(map(str, file_entry.get("match_lines", ["-"]))),
                        "severity": vuln_data["metadata"].get("severity", "MEDIUM").upper(),
                        "message": vuln_data["metadata"].get("description", "Unknown issue"),
                        "vulnerability": vuln_id
                    })
                    total_findings_added += 1

            # Update summary
            self.result["summary"]["total_findings"] = len(results["findings"])
            console.print(f"[bold green]MobSF Analysis Complete! Added {total_findings_added} findings.[/bold green]")
            self._print_apk_result(results)

        except subprocess.CalledProcessError as e:
            console.print(f"[red]MobSF error: {e.stderr}[/red]")
        except json.JSONDecodeError as e:
            console.print(f"[red]Error parsing MobSF JSON: {e} | Extracted input: {json_output}[/red]")
         
         
    def do_details(self, arg):
        """Show detailed information about a specific finding."""
        color_map = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue", "LOW": "green"}
        if not self.result or "findings" not in self.result:
            console.print("[yellow]No analysis results available. Run 'analyze' first.[/yellow]")
            return
    
        try:
            index = int(arg)
            findings = self.result.get("findings", [])
            if 0 <= index < len(findings):
                finding = findings[index]
                console.print(f"\n[bold cyan]Detailed Finding #{index}:[/bold cyan]")
                console.print(f"[bold]File:[/bold] {finding['file']}")
                console.print(f"[bold]Function:[/bold] {finding['function']}")
                console.print(f"[bold]Vulnerability:[/bold] {finding['vulnerability']}")
                console.print(f"[bold]Message:[/bold] {finding['message']}")
                console.print(f"[bold]Severity:[/bold] [{color_map.get(finding['severity'], 'white')}]{finding['severity']}[/]")
                console.print(f"[bold]Address:[/bold] {finding['address']}")
    
                if "source_file" in finding:
                    console.print(f"[bold]Source File:[/bold] {finding['source_file']}")
                    console.print(f"[bold]Source Line:[/bold] {finding['source_line']}")
                    console.print(f"[bold]Source Function:[/bold] {finding['source_function']}")
                    if finding.get("source_snippet"):
                        console.print(f"[bold]Source Snippet:[/bold]\n{finding['source_snippet']}")
    
                context = finding.get("context", {})
                if context.get("call_chain"):
                    console.print("\n[bold]Call Chain:[/bold]")
                    for call in context["call_chain"]:
                        console.print(f"    - {call}")
                if context.get("disassembly"):
                    console.print("\n[bold]Disassembly:[/bold]")
                    for line in context["disassembly"]:
                        console.print(f"    {line}")
            else:
                console.print(f"[red]Invalid index. Valid range: 0-{len(findings) - 1}[/red]")
        except ValueError:
            console.print("[red]Please provide a valid finding index.[/red]")

    def do_rop(self, arg):
        """Generate ROP gadgets from the binary. Usage: rop [--max-depth N] [--pattern "PATTERN"] [--export FILE]"""
        if not self.binary_path:
            console.print("[red]No binary set. Use 'set binary <path>' first.[/red]")
            return
        
        parser = argparse.ArgumentParser(prog="rop", description="ROP gadget finder")
        parser.add_argument("--max-depth", type=int, default=6, help="Max instructions before ret")
        parser.add_argument("--pattern", type=str, help="Filter by pattern (e.g., 'pop rdi')")
        parser.add_argument("--export", type=str, help="Export to file")
        try:
            args = parser.parse_args(shlex.split(arg))
        except SystemExit:
            console.print("[yellow]Invalid arguments. Usage: rop [--max-depth N] [--pattern \"PATTERN\"] [--export FILE][/yellow]")
            return
    
        self.finder.find_gadgets(max_depth=args.max_depth)
        gadgets = self.finder.gadgets
        
        if not gadgets:
            console.print("[yellow]No gadgets found.[/yellow]")
            return
    
        patterns = [args.pattern] if args.pattern else ["pop", "ret", "mov"]
        filtered = self.finder.filter_gadgets(patterns)
        
        console.print(f"[green]Found {len(gadgets)} gadgets (filtered to {len(filtered)} with {patterns})[/green]")
        table = Table(title="ROP Gadgets", show_lines=True)
        table.add_column("Address", style="cyan", width=10)
        table.add_column("Gadget", style="green", width=50, overflow="fold")
        table.add_column("Depth", style="magenta", width=6)
        
        filtered.sort(key=lambda g: (g["depth"], int(g["address"], 16)))
        for g in filtered[:20]:
            gadget_str = g["gadget"]
            if len(gadget_str) > 50:
                gadget_str = gadget_str[:47] + "..."
            table.add_row(f"0x{g['address']}", gadget_str, str(g["depth"]))
        
        console.print(table)
        if len(filtered) > 20:
            console.print(f"[yellow]... {len(filtered) - 20} more gadgets omitted.[/yellow]")
    
        if args.export:
            with open(args.export, "w") as f:
                for g in filtered:
                    f.write(f"0x{g['address']}: {g['gadget']} (depth: {g['depth']})\n")
            console.print(f"[green]Exported {len(filtered)} gadgets to {args.export}[/green]")

    def do_rop_chain(self, arg):
        """Generate ROP chains. Usage: rop_chain [--bss ADDR] [--ip IP] [--port PORT] [--shellcode HEX] [--export FILE]"""
        if not self.binary_path or not self.finder:
            console.print("[red]No binary set or finder initialized. Use 'set binary <path>' first.[/red]")
            return
        
        parser = argparse.ArgumentParser(prog="rop_chain", description="ROP chain generator")
        parser.add_argument("--bss", type=lambda x: int(x, 0), required=True, help="Writable memory address (e.g., 0x8abcd0)")
        parser.add_argument("--ip", default="127.0.0.1", help="Reverse shell IP")
        parser.add_argument("--port", type=int, default=4444, help="Reverse shell port")
        parser.add_argument("--shellcode", type=str, help="Shellcode as hex string (e.g., '\\x90\\x90\\xcc')")
        parser.add_argument("--export", type=str, help="Export chains to file")
        try:
            args = parser.parse_args(shlex.split(arg))
        except SystemExit:
            console.print("[yellow]Invalid arguments. Usage: rop_chain [--bss ADDR] [--ip IP] [--port PORT] [--shellcode HEX] [--export FILE]][/yellow]")
            return
        
        # Ensure gadgets are populated
        if not self.finder.gadgets:
            self.finder.find_gadgets(max_depth=6)
        
        # Parse shellcode
        shellcode_bytes = None
        if args.shellcode:
            try:
                shellcode_bytes = bytes.fromhex(args.shellcode.replace("\\x", ""))
            except ValueError:
                console.print("[red]Error: Invalid shellcode hex string.[/red]")
                return
        
        # Build chains
        chains = self.finder.build_chains(bss_addr=args.bss, ip=args.ip, port=args.port, shellcode=shellcode_bytes)
        
        # Display chains
        for name, chain in chains.items():
            console.print(f"\n[blue]ROP Chain: {name}[/blue]")
            if not chain:
                console.print("[yellow]Chain incomplete - missing gadgets[/yellow]")
                continue
            table = Table(show_lines=True)
            table.add_column("Address", style="cyan")
            table.add_column("Value", style="green")
            for step in chain:
                addr = f"0x{step['addr']:x}" if step["addr"] else "N/A"
                val = f"0x{step['value']:x}" if step["value"] is not None else "N/A"
                table.add_row(addr, val)
            console.print(table)
        
        # Export if requested
        if args.export:
            with open(args.export, "w") as f:
                for name, chain in chains.items():
                    f.write(f"\n# {name}\n")
                    for step in chain:
                        addr = f"0x{step['addr']:x}" if step["addr"] else "N/A"
                        val = f"0x{step['value']:x}" if step["value"] is not None else "N/A"
                        f.write(f"{addr}: {val}\n")
            console.print(f"[green]Exported chains to {args.export}[/green]")

    def do_vuln(self, arg):
        """Generate exploit payload from a vulnerability. Usage: vuln [--type TYPE] [--addr ADDR] [--chain CHAIN] [--bss ADDR] [--export FILE]"""
        if not self.binary_path or not self.finder:
            console.print("[red]No binary set or finder initialized. Use 'set binary <path>' first.[/red]")
            return
        
        parser = argparse.ArgumentParser(prog="vuln", description="Vulnerability to exploit mapper")
        parser.add_argument("--type", required=True, choices=["buffer_overflow"], help="Vulnerability type")
        parser.add_argument("--addr", type=lambda x: int(x, 0), required=True, help="Address of vuln (e.g., 0x401234)")
        parser.add_argument("--func", type=str, help="Function containing vuln (optional)")
        parser.add_argument("--chain", required=True, choices=["execve_bash", "reverse_shell", "shellcode"], help="ROP chain to use")
        parser.add_argument("--bss", type=lambda x: int(x, 0), required=True, help="Writable memory address")
        parser.add_argument("--ip", default="127.0.0.1", help="Reverse shell IP")
        parser.add_argument("--port", type=int, default=4444, help="Reverse shell port")
        parser.add_argument("--shellcode", type=str, help="Shellcode as hex string")
        parser.add_argument("--export", type=str, help="Export payload to file")
        try:
            args = parser.parse_args(shlex.split(arg))
        except SystemExit:
            console.print("[yellow]Invalid arguments. Usage: vuln [--type TYPE] [--addr ADDR] [--chain CHAIN] [--bss ADDR] [--export FILE]][/yellow]")
            return
        
        # Ensure gadgets are populated
        if not self.finder.gadgets:
            self.finder.find_gadgets(max_depth=6)
        
        # Parse shellcode
        shellcode_bytes = None
        if args.shellcode:
            try:
                shellcode_bytes = bytes.fromhex(args.shellcode.replace("\\x", ""))
            except ValueError:
                console.print("[red]Error: Invalid shellcode hex string.[/red]")
                return
        
        # Build the requested ROP chain
        chains = self.finder.build_chains(bss_addr=args.bss, ip=args.ip, port=args.port, shellcode=shellcode_bytes)
        chain = chains.get(args.chain)
        if not chain or any(step["addr"] is None for step in chain):
            console.print(f"[yellow]Warning: {args.chain} chain incomplete - missing gadgets[/yellow]")
            return
        
        # Calculate offset (placeholder)
        offset = self.finder.calculate_offset(args.addr, args.type, args.func)
        if offset is None:
            console.print("[red]Error: Could not calculate offset.[/red]")
            return
        
        # Build payload
        import struct
        payload = b"A" * offset
        for step in chain:
            if step["addr"]:
                payload += struct.pack("<Q", step["addr"])
        
        console.print(f"[blue]Exploit Payload for {args.type} at {hex(args.addr)}[/blue]")
        console.print(f"Offset: {offset} bytes")
        console.print(f"Payload (hex): {payload.hex()}")
        console.print(f"Length: {len(payload)} bytes")
        
        if args.export:
            with open(args.export, "wb") as f:
                f.write(payload)
            console.print(f"[green]Exported payload to {args.export}[/green]")

    def do_exit(self, arg):
        """Exit the CLI"""
        console.print("[cyan]Exiting Neutron CLI. Goodbye![/cyan]")
        return True

    # Helper Methods
    def _print_result(self, result):
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        color_map = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue", "LOW": "green"}
        
        findings = result.get("findings", [])
        if self.options["min_severity"]:
            min_level = severity_order[self.options["min_severity"]]
            findings = [f for f in findings if severity_order.get(f["severity"], 4) <= min_level]
        
        findings.sort(key=lambda x: (severity_order.get(x["severity"], 4), x.get("line", 0)))
        
        table = Table(title="Vulnerability Findings", show_header=True, header_style="bold magenta")
        table.add_column("#", justify="right")
        table.add_column("File", style="cyan")
        table.add_column("Function", style="green")
        table.add_column("Address", justify="right")
        table.add_column("Severity", style="white")
        table.add_column("Message", overflow="fold")

        all_findings = result.get("findings", [])
        for local_idx, fobj in enumerate(findings):
            global_idx = all_findings.index(fobj)
            sev = fobj["severity"]
            color = color_map.get(sev, "white")
            table.add_row(
                str(global_idx),
                fobj.get("file", "N/A"),
                fobj.get("function", "N/A"),
                str(fobj.get("address", "-")),
                f"[{color}]{sev}[/{color}]",
                fobj.get("message", "")
            )
        console.print(table)

        summary = result.get("summary", {})
        console.print(f"\n[bold]Analyzed Files:[/bold] {', '.join(summary.get('analyzed_files', []))}")
        console.print(f"[bold]Total Findings:[/bold] {summary.get('total_findings', 0)} (unfiltered)")

    def _check_and_install_tools(self):
        """Ensure required tools are installed"""
        tools = {
            "adb": "android-tools-adb",
            "emulator": "android-sdk",
            "avdmanager": "android-sdk",
            "sdkmanager": "android-sdk",
            "frida": "frida-tools"
        }
        for tool, package in tools.items():
            if not shutil.which(tool):
                console.print(f"[yellow]{tool} not found. Attempting to install {package}...[/yellow]")
                try:
                    subprocess.run(["sudo", "apt-get", "install", "-y", package], check=True)
                    if tool == "frida" and not shutil.which("frida"):
                        subprocess.run(["pip", "install", "frida-tools"], check=True)
                except subprocess.CalledProcessError:
                    console.print(f"[red]Failed to install {package}. Please install manually.[/red]")
                    return False
        return True

    def _setup_emulator(self):
        """Setup AVD and launch emulator"""
        if not self._check_and_install_tools():
            return False
    
        sdk_path = os.environ.get("ANDROID_SDK_ROOT", "/usr/lib/android-sdk")
        if not os.path.exists(sdk_path):
            console.print(f"[red]ANDROID_SDK_ROOT not found at {sdk_path}. Set it manually.[/red]")
            return False
    
        avdmanager = os.path.join(sdk_path, "cmdline-tools/latest/bin/avdmanager")
        sdkmanager = os.path.join(sdk_path, "cmdline-tools/latest/bin/sdkmanager")
        emulator = os.path.join(sdk_path, "emulator/emulator")
    
        avd_list = subprocess.run([avdmanager, "list", "avd"], capture_output=True, text=True)
        if "test_avd" not in avd_list.stdout:
            console.print("[yellow]test_avd not found. Creating...[/yellow]")
            try:
                if "system-images;android-30;google_apis;x86_64" not in subprocess.run([sdkmanager, "--list"], capture_output=True, text=True).stdout:
                    subprocess.run([sdkmanager, "system-images;android-30;google_apis;x86_64"], check=True)
                subprocess.run([avdmanager, "create", "avd", "-n", "test_avd", "-k", "system-images;android-30;google_apis;x86_64", "--force"], check=True)
            except subprocess.CalledProcessError as e:
                console.print(f"[red]Failed to create AVD: {e.stderr}[/red]")
                return False
    
        devices = subprocess.run(["adb", "devices"], capture_output=True, text=True).stdout
        if "emulator" not in devices:
            console.print("[yellow]Starting emulator...[/yellow]")
            self.emulator_proc = subprocess.Popen([emulator, "-avd", "test_avd", "-writable-system", "-no-snapshot", "-selinux", "permissive"])
            console.print("[yellow]Waiting for emulator to register with adb (this may take a few minutes)...[/yellow]")
            try:
                subprocess.run(["adb", "wait-for-device"], timeout=300, check=True)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
                console.print(f"[red]Emulator failed to register with adb after 5 minutes: {e}[/red]")
                self.emulator_proc.terminate()
                return False
    
            console.print("[yellow]Waiting for Android system to boot (this may take a few minutes)...[/yellow]")
            boot_timeout = 300
            start_time = time.time()
            while time.time() - start_time < boot_timeout:
                try:
                    boot_status = subprocess.run(
                        ["adb", "shell", "getprop sys.boot_completed"],
                        capture_output=True, text=True, check=True
                    ).stdout.strip()
                    if boot_status == "1":
                        time.sleep(120)
                        console.print("[green]Android system booted successfully.[/green]")
                        break
                except subprocess.CalledProcessError:
                    pass
                time.sleep(5)
            else:
                console.print("[red]Android system failed to boot within 5 minutes.[/red]")
                self.emulator_proc.terminate()
                return False
    
        if "emulator" not in subprocess.run(["adb", "devices"], capture_output=True, text=True).stdout:
            console.print("[red]Emulator stopped unexpectedly.[/red]")
            return False
    
        return True
    
       
    def _setup_frida(self):
        """Download and install Frida server on emulator"""
        if not shutil.which("frida"):
            console.print("[red]Frida not installed locally.[/red]")
            return False
    
        # Check if frida-server is already on device
        frida_check = subprocess.run(["adb", "shell", "ls /data/local/tmp/frida-server"], capture_output=True, text=True)
        if "No such file" in frida_check.stderr or not frida_check.stdout:
            console.print("[yellow]Frida server not found on device. Downloading...[/yellow]")
            frida_version = "16.4.2"  # update as needed
            frida_url = f"https://github.com/frida/frida/releases/download/{frida_version}/frida-server-{frida_version}-android-x86_64.xz"
            frida_file = "frida-server"
            frida_server = f"frida-server-{frida_version}-android-x86_64"
    
            # Download if not present
            if not os.path.exists(frida_file):
                try:
                    response = requests.get(frida_url, stream=True)
                    response.raise_for_status()
                    with open(frida_file, "wb") as f:
                        f.write(response.content)
                except requests.RequestException as e:
                    console.print(f"[red]Failed to download Frida server: {e}[/red]")
                    return False
    
            # Decompress, overwriting if exists
            if os.path.exists(frida_server):
                pass
            else:
                try:
                    subprocess.run(["xz", "-d", frida_file], capture_output=True, text=True, check=True)
                except subprocess.CalledProcessError as e:
                    console.print(f"[red]Failed to decompress Frida server: {e.stderr}[/red]")
                    return False
        
            # Push to emulator and clean up
            try:
                subprocess.run(["adb", "push", frida_server, "/data/local/tmp/frida-server"], check=True)
                subprocess.run(["adb", "shell", "chmod 755 /data/local/tmp/frida-server"], check=True)
                if os.path.exists(frida_file):
                    os.remove(frida_file)  # Clean up .xz
                if os.path.exists(frida_server):
                    os.remove(frida_server)  # Clean up decompressed file
            except subprocess.CalledProcessError as e:
                console.print(f"[red]Failed to install Frida server: {e.stderr}[/red]")
                return False
    
        # Start frida-server if not running
        if "frida-server" not in subprocess.run(["adb", "shell", "ps"], capture_output=True, text=True).stdout:
            console.print("[yellow]Starting frida-server...[/yellow]")
            subprocess.Popen(["adb", "shell", "/data/local/tmp/frida-server &"])
            time.sleep(5)
            if not subprocess.run(["frida-ps", "-U"], capture_output=True, text=True).stdout:
                console.print("[red]Frida server failed to start.[/red]")
                return False
        return True
   
    def do_emulate(self, args):
        """Run dynamic analysis on the APK with refined logcat and emulator shutdown"""
        if not self.binary_path or not self.binary_path.endswith(".apk"):
            console.print("[red]Error: Set an APK first with 'set binary /path/to/apk'[/red]")
            return
    
        console.print(f"\nStarting dynamic analysis for [green]{self.binary_path}[/green]...\n")
        findings = []
    
        smali_dir = "apk_smali"
        if not os.path.exists(smali_dir):
            console.print("[yellow]Disassembling APK for package name...[/yellow]")
            try:
                subprocess.run(["apktool", "d", "-f", self.binary_path, "-o", smali_dir], capture_output=True, text=True, check=True)
            except subprocess.CalledProcessError as e:
                console.print(f"[red]Failed to disassemble APK: {e.stderr}[/red]")
                return
    
        if not self._setup_emulator():
            console.print("[red]Emulator setup failed. Aborting.[/red]")
            return
    
        # Start mitmproxy in background
        console.print("[yellow]Starting mitmproxy in background...[/yellow]")
        if not shutil.which("mitmproxy"):
            subprocess.run(["pip", "install", "mitmproxy"], check=True)
        if not os.path.exists("mitm_script.py"):
            console.print("[red]mitm_script.py not found in current directory.[/red]")
            return
        mitm_log = open("mitmproxy_out.log", "w")
        mitm_proc = subprocess.Popen(
            ["mitmproxy", "-m", "transparent", "-s", "mitm_script.py", "-w", "mitmproxy.log"],
            stdout=mitm_log, stderr=mitm_log, text=True
        )

        try:
            subprocess.run(["adb", "shell", "settings put global http_proxy 127.0.0.1:8080"], capture_output=True, text=True, check=True)
            time.sleep(5)
        except Exception as e:
            console.print("[red]Failed to put global http_proxy settings[/red]")
            console.print("[red]There will be no MITM analysis on this run, sorry.[/red]")
    
        if not self._setup_frida():
            console.print("[red]Frida setup failed. Aborting.[/red]")
            mitm_proc.terminate()
            mitm_log.close()
            subprocess.run(["adb", "shell", "settings delete global http_proxy"], capture_output=True, text=True)
            return
    
        try:
            # Install APK
            console.print("[yellow]Installing APK...[/yellow]")
            subprocess.run(["adb", "install", self.binary_path], capture_output=True, text=True, check=True)
            package_name = self._get_package_name(smali_dir)
            if package_name == "com.example.unknown":
                console.print("[red]Failed to extract package name from manifest.[/red]")
                mitm_proc.terminate()
                mitm_log.close()
                subprocess.run(["adb", "shell", "settings delete global http_proxy"], capture_output=True, text=True)
                return
    
            # Start app
            console.print("[yellow]Launching app...[/yellow]")
            result = subprocess.run(
                ["adb", "shell", "monkey", "-p", package_name, "1"],
                capture_output=True, text=True, check=True
            )
            console.print(f"[yellow]Monkey output: {result.stdout}[/yellow]")
    
            # Pause for user setup
            console.print("[yellow]App launched. Please configure the app (e.g., log in) if needed.[/yellow]")
            console.print("[yellow]Press Enter when ready to proceed with analysis...[/yellow]")
            input()
    
            # Logcat capture
            console.print("[yellow]Capturing logs...[/yellow]")
            logcat_file = "logcat.txt"
            with open(logcat_file, "w") as f:
                proc = subprocess.Popen(["adb", "logcat", "-d"], stdout=f)
                time.sleep(10)
                proc.terminate()
            with open(logcat_file, "r") as f:
                logs = f.read()
                sensitive_patterns = r"(?i)(password|key|token|secret)\s*[:=]\s*([^\s\"']{6,})"  # Min 6 chars, no quotes/spaces
                matches = re.findall(sensitive_patterns, logs)
                noise_filters = ["arg:", "args:", "Events", "##", "bash", "data="]  # Known false positives
                for match in matches:
                    secret_type, secret_value = match
                    if not any(noise in secret_value for noise in noise_filters):
                        findings.append({
                            "file": "runtime",
                            "function": "N/A",
                            "address": "-",
                            "severity": "HIGH",
                            "message": f"Sensitive data in logcat output ({secret_type})",
                            "vulnerability": "SensitiveDataLeak",
                            "secret": secret_value
                        })
    
            # Frida hooks
            console.print("[yellow]Hooking with Frida...[/yellow]")
            if not os.path.exists("frida_hooks.js"):
                console.print("[red]frida_hooks.js not found in current directory.[/red]")
                mitm_proc.terminate()
                mitm_log.close()
                subprocess.run(["adb", "shell", "settings delete global http_proxy"], capture_output=True, text=True)
                return
            frida_proc = subprocess.Popen(
                ["frida", "-U", "-f", package_name, "-l", "frida_hooks.js"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            time.sleep(20)
            frida_output, frida_error = frida_proc.communicate(timeout=20)
            frida_proc.terminate()
    
            lines = frida_output.splitlines()
            for line in lines:
                if "Weak cryptography" in line:
                    findings.append({"file": "runtime", "function": "Cipher.getInstance", "address": "-", "severity": "HIGH", "message": line, "vulnerability": "WeakCryptography", "secret": "-"})
                elif "SecretKeySpec init" in line:
                    secret_match = re.search(r"key: ([^\s]+)", line)
                    secret = secret_match.group(1) if secret_match else "-"
                    findings.append({"file": "runtime", "function": "SecretKeySpec", "address": "-", "severity": "MEDIUM", "message": line, "vulnerability": "SensitiveDataExposure", "secret": secret})
                elif "Unencrypted HTTP" in line:
                    findings.append({"file": "runtime", "function": "HttpURLConnection.connect", "address": "-", "severity": "HIGH", "message": line, "vulnerability": "InsecureCommunication", "secret": "-"})
                elif "OkHttp Request to" in line:
                    findings.append({"file": "runtime", "function": "OkHttp.Request", "address": "-", "severity": "INFO", "message": line, "vulnerability": "NetworkActivity", "secret": "-"})
                elif "Sensitive data in file" in line:
                    secret_match = re.search(r"WARNING: Sensitive data in file: (.+)", line)
                    secret = secret_match.group(1) if secret_match else "-"
                    findings.append({"file": "runtime", "function": "FileOutputStream.write", "address": "-", "severity": "HIGH", "message": line, "vulnerability": "SensitiveDataLeak", "secret": secret})
                elif "Sensitive data in SharedPreferences" in line:
                    secret_match = re.search(r"WARNING: Sensitive data in SharedPreferences: (.+)", line)
                    secret = secret_match.group(1) if secret_match else "-"
                    findings.append({"file": "runtime", "function": "SharedPreferences.putString", "address": "-", "severity": "HIGH", "message": line, "vulnerability": "SensitiveDataLeak", "secret": secret})
                elif "Intent.putExtra" in line:
                    secret_match = re.search(r"Intent.putExtra: .+=(.+)", line)
                    secret = secret_match.group(1) if secret_match else "-"
                    findings.append({"file": "runtime", "function": "Intent.putExtra", "address": "-", "severity": "INFO", "message": line, "vulnerability": "IPCActivity", "secret": secret})
                elif "Sensitive data in SQL" in line:
                    secret_match = re.search(r"WARNING: Sensitive data in SQL: (.+)", line)
                    secret = secret_match.group(1) if secret_match else "-"
                    findings.append({"file": "runtime", "function": "SQLiteDatabase.execSQL", "address": "-", "severity": "HIGH", "message": line, "vulnerability": "SensitiveDataLeak", "secret": secret})
                elif "Unencrypted WebView URL" in line:
                    findings.append({"file": "runtime", "function": "WebView.loadUrl", "address": "-", "severity": "HIGH", "message": line, "vulnerability": "InsecureCommunication", "secret": "-"})
                elif "Sensitive data in clipboard" in line:
                    secret_match = re.search(r"WARNING: Sensitive data in clipboard: (.+)", line)
                    secret = secret_match.group(1) if secret_match else "-"
                    findings.append({"file": "runtime", "function": "ClipboardManager.setPrimaryClip", "address": "-", "severity": "HIGH", "message": line, "vulnerability": "SensitiveDataLeak", "secret": secret})
                elif "Class.forName" in line:
                    findings.append({"file": "runtime", "function": "Class.forName", "address": "-", "severity": "INFO", "message": line, "vulnerability": "Reflection", "secret": "-"})
                elif "DexClassLoader init" in line:
                    findings.append({"file": "runtime", "function": "DexClassLoader", "address": "-", "severity": "MEDIUM", "message": line, "vulnerability": "DynamicCodeLoading", "secret": "-"})
                elif "WhatsApp MessageKey" in line or "WhatsApp HttpRequest" in line:
                    findings.append({"file": "runtime", "function": "WhatsAppSpecific", "address": "-", "severity": "INFO", "message": line, "vulnerability": "AppSpecific", "secret": "-"})
            if frida_error:
                console.print(f"[yellow]Frida errors: {frida_error}[/yellow]")
    
            # mitmproxy cleanup and parsing
            console.print("[yellow]Stopping mitmproxy and parsing traffic...[/yellow]")
            mitm_proc.terminate()
            mitm_log.close()
            subprocess.run(["adb", "shell", "settings delete global http_proxy"], capture_output=True, text=True)
            if os.path.exists("mitmproxy.log"):
                with open("mitmproxy.log", "r") as f:
                    mitm_output = f.read()
                    lines = mitm_output.splitlines()
                    for line in lines:
                        if "Sensitive data detected" in line or "Sensitive data in response" in line:
                            secret_match = re.search(r"Sensitive data (?:detected|in response): (.+)", line)
                            secret = secret_match.group(1) if secret_match else "-"
                            findings.append({
                                "file": "network",
                                "function": "N/A",
                                "address": "-",
                                "severity": "HIGH",
                                "message": line,
                                "vulnerability": "SensitiveDataLeak",
                                "secret": secret
                            })
                        elif "Request URL" in line:
                            findings.append({
                                "file": "network",
                                "function": "N/A",
                                "address": "-",
                                "severity": "INFO",
                                "message": line,
                                "vulnerability": "NetworkActivity",
                                "secret": "-"
                            })
    
        except subprocess.CalledProcessError as e:
            console.print(f"[red]Dynamic error (return code {e.returncode}): {e.stderr or 'No stderr output'}[/red]")
            console.print(f"[yellow]Stdout: {e.stdout}[/yellow]")
            if 'mitm_proc' in locals():
                mitm_proc.terminate()
                mitm_log.close()
            if hasattr(self, 'emulator_proc'):
                self.emulator_proc.terminate()
            subprocess.run(["adb", "shell", "settings delete global http_proxy"], capture_output=True, text=True)
        except subprocess.TimeoutExpired:
            console.print("[yellow]Dynamic analysis timed out[/yellow]")
            if 'mitm_proc' in locals():
                mitm_proc.terminate()
                mitm_log.close()
            if hasattr(self, 'emulator_proc'):
                self.emulator_proc.terminate()
            subprocess.run(["adb", "shell", "settings delete global http_proxy"], capture_output=True, text=True)
        finally:
            # Emulator cleanup
            if hasattr(self, 'emulator_proc') and self.emulator_proc.poll() is None:
                console.print("[yellow]Shutting down emulator...[/yellow]")
                self.emulator_proc.terminate()
                try:
                    self.emulator_proc.wait(timeout=20)  # Give it 20s to exit gracefully
                except subprocess.TimeoutExpired:
                    console.print("[yellow]Emulator didn't shut down gracefully, forcing kill...[/yellow]")
                    self.emulator_proc.kill()
                    subprocess.run(["adb", "emu", "kill"], capture_output=True, text=True)  # Fallback
    
        self.result = {"findings": findings, "summary": {"analyzed_files": ["runtime"], "total_findings": len(findings)}}
        console.print(f"[bold green]Dynamic Analysis Complete! Found {len(findings)} findings.[/bold green]")
        self._print_apk_result(self.result)
    
       
    def _get_package_name(self, smali_dir):
        """Extract package name from AndroidManifest.xml"""
        manifest_path = os.path.join(smali_dir, "AndroidManifest.xml")
        if not os.path.exists(manifest_path):
            return "com.example.unknown"
        with open(manifest_path, "r") as f:
            match = re.search(r'package="([^"]+)"', f.read())
            return match.group(1) if match else "com.example.unknown"


    def _print_finding_detail(self, finding, idx):
        console.print(f"\n[bold cyan]Details for Finding #{idx}[/bold cyan]")
        console.print(f"[bold]File:[/bold] {finding.get('file','N/A')}")
        console.print(f"[bold]Function:[/bold] {finding.get('function','N/A')}")
        console.print(f"[bold]Line:[/bold] {finding.get('line','-')}")
        console.print(f"[bold]Severity:[/bold] {finding.get('severity','N/A')}")
        console.print(f"[bold]Message:[/bold] {finding.get('message','(none)')}")
        
        if "pointer_offsets" in finding:
            console.print(f"[bold blue]Pointer Offsets:[/bold blue] {finding['pointer_offsets']}")
        if "call_chain" in finding:
            console.print("[bold blue]Call Chain:[/bold blue]")
            for c in finding["call_chain"]:
                console.print(f"  -> {c}")
        console.print("[bold green]\nEnd of Detail.[/bold green]")


    def _print_apk_result(self, result):
        """Print APK analysis results with secret highlighting and severity colors"""
        if not result or "findings" not in result or "summary" not in result:
            console.print("[red]No results to display.[/red]")
            return
        
        findings = result["findings"]
        summary = result["summary"]
        
        table = Table(title="Vulnerability Findings", show_lines=True)
        table.add_column("#", justify="right", style="cyan", no_wrap=True)
        table.add_column("File", style="magenta")
        table.add_column("Function", style="green")
        table.add_column("Address", justify="center")
        table.add_column("Severity", justify="center")
        table.add_column("Message", style="white")
        table.add_column("Secret", style="yellow", justify="center")  # Optional column
        
        for idx, finding in enumerate(findings):  # Start at 0
            # Extract secret if present, otherwise use "-"
            secret = finding.get("secret", "-")
            if secret == "-" and "Hardcoded string match" in finding["message"]:
                # Extract secret from message for in-house HardcodedSecrets findings
                secret = finding["message"].split("Hardcoded string match: ")[-1]
            
            # Color-code severity
            severity_color = (
                "red" if finding["severity"] == "HIGH" else
                "yellow" if finding["severity"] == "MEDIUM" else
                "green"
            )
            
            table.add_row(
                str(idx),
                finding["file"],
                finding["function"],
                finding["address"],
                f"[{severity_color}]{finding['severity']}[/{severity_color}]",
                finding["message"],
                secret
            )
    
        console.print(table)
        console.print(f"\nAnalyzed Files: {', '.join(summary['analyzed_files'])}")
        console.print(f"Total Findings: {summary['total_findings']} (unfiltered)")
     

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Neutron CLI (non-interactive mode)")
    parser.add_argument("--binary", help="Path to binary file")
    parser.add_argument("--graph", action="store_true", help="Generate CFG graph if findings exist")
    parser.add_argument("--filter", choices=["LOW","MEDIUM","HIGH","CRITICAL"], help="Minimum severity filter")
    args = parser.parse_args()
    
    if args.binary:
        cli = NeutronCLI()
        cli.binary_path = args.binary
        cli.options["graph"] = args.graph
        if args.filter:
            cli.options["min_severity"] = args.filter
        cli.do_analyze("")
    else:
        NeutronCLI().cmdloop()
