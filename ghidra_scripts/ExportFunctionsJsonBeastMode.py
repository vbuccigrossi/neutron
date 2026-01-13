# -*- coding: utf-8 -*-
# ExportFunctionsJsonBeastMode.py
# ------------------------------------------------------------------------
# Ghidra script to export comprehensive function-level data in JSON format.
# Captures disassembly, decompilation, p-code ops, calls, CFG, local/global refs,
# and more. This data can be used by external analyzers (Z3-based, ML-based, etc.)
# to detect deeper vulnerabilities (heap overflows, UAF, format strings, etc.).
#
# HOW TO USE:
# 1. In Ghidra, open your project/binary.
# 2. Go to "Window" -> "Script Manager".
# 3. Place this script file in your Ghidra script directory (or open it in Script Manager).
# 4. Edit the OUTPUT_FILE path below if desired.
# 5. Click "Run" or press the green "play" icon in Script Manager.
# 6. The script writes a JSON file with the name you set in OUTPUT_FILE.
#
# NOTE: The output can be very large for big binaries!
# Adjust as needed.
# ------------------------------------------------------------------------

import json
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.program.model.block import BasicBlockModel
from ghidra.program.model.symbol import RefType, SourceType

# Change this path as desired:
OUTPUT_FILE = "/tmp/neutron_functions.json"

def export_comprehensive_data():
    """
    Main function that gathers comprehensive function data for advanced vulnerability detection.
    """
    program = currentProgram
    monitor = ConsoleTaskMonitor()
    fm = program.getFunctionManager()
    refMgr = program.getReferenceManager()
    listing = program.getListing()
    decompiler = DecompInterface()
    decompiler.openProgram(program)

    bbm = BasicBlockModel(program)
    all_funcs = list(fm.getFunctions(True))

    # Build "called_by" references: for each function, store where calls come from
    calls_to_map = {}
    for func in all_funcs:
        calls_to_map[func.getEntryPoint()] = []

    # For each function, for each instruction "CALL", note the target
    for func in all_funcs:
        body = func.getBody()
        instr_iter = listing.getInstructions(body, True)
        for instr in instr_iter:
            if instr.getMnemonicString() == "CALL":
                refs_from = refMgr.getReferencesFrom(instr.getAddress())
                for ref in refs_from:
                    if ref.getReferenceType().isCall():
                        callee_addr = ref.getToAddress()
                        if callee_addr in calls_to_map:
                            calls_to_map[callee_addr].append(func.getEntryPoint())

    # Container for final data
    functions_data = []

    for func in all_funcs:
        func_dict = {}
        func_name = func.getName()
        entry_addr = func.getEntryPoint()

        # Basic info
        func_dict["name"] = func_name
        func_dict["address"] = str(entry_addr)
        func_dict["signature"] = str(func.getSignature())

        # Parameters
        params = {}
        for p in func.getParameters():
            params[p.getName()] = {
                "data_type": p.getDataType().getName(),
                "source_type": str(p.getSource())  # e.g., SourceType.USER_DEFINED, DEFAULT, etc.
            }
        func_dict["parameters"] = params

        # Local Variables
        local_vars = {}
        try:
            for lv in func.getLocalVariables():
                # We'll try to glean a size if it’s a known array. This is heuristic.
                # More advanced logic might parse DataType components, etc.
                var_type = lv.getDataType().getName()
                var_dict = {
                    "type": var_type,
                    "stack_offset": lv.getStackOffset(),
                    "source_type": str(lv.getSource())
                }
                local_vars[lv.getName()] = var_dict
        except Exception as e:
            # Not all functions have well-defined local vars (thunks, etc.)
            pass
        func_dict["local_variables"] = local_vars

        # Called-by
        called_by_list = []
        if entry_addr in calls_to_map:
            for caller_entry in calls_to_map[entry_addr]:
                caller_func = fm.getFunctionAt(caller_entry)
                if caller_func:
                    called_by_list.append({
                        "name": caller_func.getName(),
                        "address": str(caller_func.getEntryPoint())
                    })
        func_dict["called_by"] = called_by_list

        # Calls from this function
        calls_list = []
        body_instructions = listing.getInstructions(func.getBody(), True)
        for instr in body_instructions:
            if instr.getMnemonicString() == "CALL":
                call_addr = str(instr.getAddress())
                refs_from = refMgr.getReferencesFrom(instr.getAddress())
                target_name = "<INDIRECT_CALL>"
                for rf in refs_from:
                    if rf.getReferenceType().isCall():
                        callee_func = fm.getFunctionAt(rf.getToAddress())
                        if callee_func:
                            target_name = callee_func.getName()
                        else:
                            target_name = "sub_" + str(rf.getToAddress())
                        break
                calls_list.append({
                    "address": call_addr,
                    "target": target_name
                })
        func_dict["calls"] = calls_list

        # Control-Flow Graph (Basic Blocks)
        cfg_blocks = []
        try:
            blocks = bbm.getCodeBlocksContaining(func.getBody(), monitor)
            while blocks.hasNext():
                block = blocks.next()
                block_dict = {
                    "start_address": str(block.getFirstStartAddress()),
                    "size": block.getNumAddresses(),
                    "successors": []
                }
                dest_iter = block.getDestinations(monitor)
                while dest_iter.hasNext():
                    dest_ref = dest_iter.next()
                    block_dict["successors"].append(str(dest_ref.getDestinationAddress()))
                cfg_blocks.append(block_dict)
        except:
            # Some functions are trivial or cause issues in the block model
            pass
        func_dict["cfg"] = cfg_blocks

        # Disassembly
        disasm_list = []
        body_instructions = listing.getInstructions(func.getBody(), True)
        for instr in body_instructions:
            addr_str = str(instr.getAddress())
            ops = []
            for i in range(instr.getNumOperands()):
                ops.append(instr.getDefaultOperandRepresentation(i))
            disasm_list.append({
                "address": addr_str,
                "mnemonic": instr.getMnemonicString(),
                "operands": ops
            })
        func_dict["disassembly"] = disasm_list

        # Decompile
        try:
            decomp_result = decompiler.decompileFunction(func, 30, monitor)
            if decomp_result and decomp_result.getDecompiledFunction():
                func_dict["decompiled"] = decomp_result.getDecompiledFunction().getC()
            else:
                func_dict["decompiled"] = ""
        except:
            func_dict["decompiled"] = ""

        # Collect p-code ops for deeper analysis
        pcode_ops_list = []
        if decomp_result:
            hf = decomp_result.getHighFunction()
            if hf:
                ops = hf.getPcodeOps()
                for op in ops:
                    op_dict = {
                        "seq_address": str(op.getSeqnum().getTarget()),
                        "opcode": op.getMnemonic(),
                        "inputs": [],
                        "output": None
                    }
                    if op.getOutput():
                        op_dict["output"] = str(op.getOutput())
                    in_count = op.getNumInputs()
                    for iidx in range(in_count):
                        inv = op.getInput(iidx)
                        if inv is not None:
                            op_dict["inputs"].append(str(inv))
                    pcode_ops_list.append(op_dict)
        func_dict["pcode_ops"] = pcode_ops_list

        # Memory references (reads/writes)
        mem_refs = []
        body_instructions = listing.getInstructions(func.getBody(), True)
        for instr in body_instructions:
            mnemonic = instr.getMnemonicString().lower()
            # Check if instruction references memory
            for i in range(instr.getNumOperands()):
                op_str = instr.getDefaultOperandRepresentation(i)
                # Heuristic: if there's a bracket or 'PTR' substring, it's likely a memory access
                if "[" in op_str or " ptr" in op_str.lower():
                    mem_refs.append({
                        "instr_address": str(instr.getAddress()),
                        "mnemonic": mnemonic,
                        "operand_index": i,
                        "operand_str": op_str
                    })
        func_dict["memory_accesses"] = mem_refs

        # References to global variables (if any)
        # We'll look for data references from this function's instructions
        global_var_refs = []
        body_instructions = listing.getInstructions(func.getBody(), True)
        for instr in body_instructions:
            refs_from = refMgr.getReferencesFrom(instr.getAddress())
            for rf in refs_from:
                if rf.getReferenceType() in (RefType.DATA, RefType.READ, RefType.WRITE):
                    to_addr = rf.getToAddress()
                    # Check if this address is in the program's global/data space
                    if to_addr and not func.getBody().contains(to_addr):
                        global_var_refs.append({
                            "from": str(instr.getAddress()),
                            "to": str(to_addr),
                            "ref_type": str(rf.getReferenceType())
                        })
        func_dict["global_references"] = global_var_refs

        # Put it all together
        functions_data.append(func_dict)

    # Write output
    with open(OUTPUT_FILE, "w") as fp:
        json.dump({"functions": functions_data}, fp, indent=2)

    with open("data.json", "w") as fp:
        json.dump({"functions": functions_data}, fp, indent=2)

    print("[+] Export complete. Wrote data to %s" % OUTPUT_FILE)


# -------------------------------------------
# MAIN ENTRYPOINT FOR THE SCRIPT
# -------------------------------------------
if __name__ == "__main__":
    export_comprehensive_data()

