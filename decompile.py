# decompile.py
import subprocess
import json
import os
import uuid
import tempfile

def analyze_binary(binary_path):
    """
    Runs Ghidra headless with ExportFunctionsJsonBeastMode script to produce JSON,
    augments it with strings from the binary, and returns a dict: {"functions": [...], "strings": [...] }
    
    Requirements:
      - Ghidra installed at GHIDRA_PATH
      - ExportFunctionsJsonBeastMode.py in SCRIPTS_DIR
      - 'strings' command available in PATH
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
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as e:
        print(f"[!] Ghidra headless run failed: {e}")
        return {"functions": [], "strings": []}

    # Move the JSON output to a unique path
    if os.path.exists(default_json_path):
        os.rename(default_json_path, final_json_path)
    else:
        print("[!] No JSON output found; possibly an error in the Ghidra script.")
        return {"functions": [], "strings": []}

    # Load the JSON
    with open(final_json_path, "r") as fp:
        data = json.load(fp)

    # Clean up
    os.remove(final_json_path)

    # Extract strings from the binary
    try:
        strings_output = subprocess.run(
            ["strings", abs_bin],
            capture_output=True,
            text=True,
            check=True
        ).stdout.splitlines()
        # Filter strings: min length 4, unique entries
        strings_data = sorted(set(s for s in strings_output if len(s) >= 4))
    except subprocess.CalledProcessError as e:
        print(f"[!] Failed to run 'strings' on binary: {e}")
        strings_data = []

    # Augment the data with strings
    data["strings"] = [{"string": s, "address": "-"} for s in strings_data]

    return data

# Example usage
if __name__ == "__main__":
    binary_path = "./lib/armeabi-v7a/libfoo.so"
    result = analyze_binary(binary_path)
    with open("output.json", "w") as f:
        json.dump(result, f, indent=2)
    print(f"Found {len(result.get('functions', []))} functions and {len(result.get('strings', []))} strings")
