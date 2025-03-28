# detection_modules/base_module.py
from abc import ABC, abstractmethod

class DetectionModule(ABC):
    def _get_context(self, func: dict, addr: str, binary_path: str) -> dict:
        """Gather call chain and disassembly context for a finding."""
        disasm = func.get("disassembly", [])
        calls = func.get("calls", [])
        func_name = func.get("name", "unknown")
        
        # Call chain: Build a path to the vuln call
        call_chain = []
        vuln_call = None
        
        # Find the specific vuln call
        for call in calls:
            if call.get("address", "") == addr:
                vuln_call = call
                call_chain.append(f"{call.get('target', 'unknown')} @ {call.get('address', 'N/A')}")
                break
        
        # Approximate the call stack upward
        if vuln_call:
            # Assume this function was called from a parent (e.g., main or another func)
            # Ghidra doesn't give us a full stack, so we simulate from function entry
            call_chain.insert(0, f"{func_name} @ {func.get('address', 'N/A')}")
            
            # If we had a call graph, we'd trace back further (e.g., main -> vuln2)
            # For now, assume a simple parent like 'main' or caller from prior calls
            for call in calls:
                if call.get("target", "") == func_name and call.get("address", "") < addr:
                    call_chain.insert(0, f"{call.get('caller', 'main')} @ {call.get('address', 'N/A')}")
                    break  # Stop at first plausible parent
        
        # Disassembly: 5 instructions before and after addr
        disasm_snippet = []
        addr_idx = next((i for i, instr in enumerate(disasm) if instr.get("address") == addr), -1)
        if addr_idx != -1:
            start = max(0, addr_idx - 5)
            end = min(len(disasm), addr_idx + 6)
            disasm_snippet = [f"{instr.get('address', 'N/A')}: {instr.get('instruction', 'N/A')}"
                            for instr in disasm[start:end]]
        
        return {
            "call_chain": call_chain[-5:],  # Last 5 for brevity
            "disassembly": disasm_snippet
        }

    # Existing methods unchanged

    @abstractmethod
    def gather_constraints(self, solver, func_data, options):
        """
        Step 1: Called to let the module add constraints for this function.
        """
        pass

    @abstractmethod
    def check_feasibility(self, solver, func_data, options):
        """
        Step 2: Called to let the module do scenario checks & return findings.
        """
        pass

