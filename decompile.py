# decompile.py
import subprocess
import json
import os
import uuid
import tempfile

def analyze_binary(binary_path):
    """
    Runs Ghidra headless with ExportFunctionsJsonBeastMode script to produce JSON,
    loads that JSON, and returns a dict: {"functions": [...] }
    
    Requirements:
      - Ghidra installed at GHIDRA_PATH
      - ExportFunctionsJsonBeastMode.py in SCRIPTS_DIR
    """
    GHIDRA_PATH = "/opt/ghidra/ghidra_11.3.1_PUBLIC/support/analyzeHeadless"  # adapt to your environment
    PROJECT_DIR = "/tmp/neutron_project"
    PROJECT_NAME = "neutron_test"
    SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "ghidra_scripts"))
    EXPORT_SCRIPT = os.path.join(SCRIPTS_DIR, "ExportFunctionsJsonBeastMode.py")

    abs_bin = os.path.abspath(binary_path)
    unique_id = uuid.uuid4().hex
    default_json_path = "/tmp/neutron_functions.json"
    final_json_path = os.path.join(tempfile.gettempdir(), f"neutron_functions_{unique_id}.json")

    # Run Ghidra
    cmd = [
        GHIDRA_PATH,
        PROJECT_DIR,
        PROJECT_NAME,
        "-import", abs_bin,
        "-postScript", EXPORT_SCRIPT, 
        "-deleteProject"
    ]

    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[!] Ghidra headless run failed: {e}")
        return {"functions": []}

    # Move the JSON output to a unique path
    if os.path.exists(default_json_path):
        os.rename(default_json_path, final_json_path)
    else:
        print("[!] No JSON output found; possibly an error in the Ghidra script.")
        return {"functions": []}

    # Load the JSON
    with open(final_json_path, "r") as fp:
        data = json.load(fp)

    # Optional: remove the file
    os.remove(final_json_path)

    # 'data' should be { "functions": [...] } from the Beast Mode script
    return data

