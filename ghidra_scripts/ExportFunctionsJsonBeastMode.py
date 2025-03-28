# ExportFunctionsJsonBeastMode_WithFunctionID.py
import json

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.program.model.block import BasicBlockModel
from ghidra.program.model.symbol import RefType

DEBUG_MODE = False
OUTPUT_FILE = "/tmp/neutron_functions.json"
FIDB_PATH = "/mnt/hgfs/neutron/ghidra-fidb-repo/libc-x86.LE.64.default.fidb"

def debug_print(msg):
    if DEBUG_MODE:
        print("[DEBUG] " + msg)

def any_input_tainted(pc_op, varnode_to_sym, symbol_map):
    for i in range(pc_op.getNumInputs()):
        in_vn = pc_op.getInput(i)
        if in_vn:
            s_n = varnode_to_sym.get(in_vn)
            if s_n and symbol_map[s_n]["tainted"]:
                debug_print("Input %s at %s is tainted" % (s_n, str(pc_op.getSeqnum().getTarget())))
                return True
    return False

def main():
    debug_print("Starting ExportFunctionsJsonBeastMode with Function ID...")

    try:
        program = currentProgram
        monitor = ConsoleTaskMonitor()
        fm = program.getFunctionManager()
        refMgr = program.getReferenceManager()
        decompiler = DecompInterface()
        decompiler.openProgram(program)

        # Phase 1: Load Function ID Database and Schedule Analyzers
        try:
            from ghidra.feature.fid.service import FidService
            from ghidra.app.util.opinion import AutoAnalysisManager
            fid_service = FidService()
            debug_print("Loading Function ID database from %s..." % FIDB_PATH)
            fid_service.loadFidDb(FIDB_PATH)
            auto_mgr = AutoAnalysisManager.getAnalysisManager(program)
            if auto_mgr:
                debug_print("Scheduling Function ID analyzers...")
                auto_mgr.scheduleAnalyzer("Function ID", True)
                auto_mgr.scheduleAnalyzer("Apply Function Signature", True)
                auto_mgr.reAnalyzeAll(monitor)
            else:
                debug_print("AutoAnalysisManager unavailable.")
        except Exception as e:
            debug_print("Function ID setup failed: %s" % str(e))

        all_funcs = list(fm.getFunctions(True))
        debug_print("Total functions found: %d" % len(all_funcs))
        func_by_name = {f.getName(): f for f in all_funcs}

        # Phase 2: Build Calls & Addresses
        call_graph = {fn.getName(): [] for fn in all_funcs}
        for func in all_funcs:
            f_name = func.getName()
            instr_iter = program.getListing().getInstructions(func.getBody(), True)
            for instr in instr_iter:
                if instr.getMnemonicString() == "CALL":
                    call_addr = str(instr.getAddress())
                    refs = refMgr.getReferencesFrom(instr.getAddress())
                    target_found = False
                    for r in refs:
                        if r.getReferenceType().isCall():
                            target_addr = r.getToAddress()
                            target_func = fm.getFunctionAt(target_addr)
                            call_graph[f_name].append({
                                "address": call_addr,
                                "target": target_func.getName() if target_func else ("unknown_" + str(target_addr))
                            })
                            target_found = True
                            break
                    if not target_found:
                        call_graph[f_name].append({
                            "address": call_addr,
                            "target": "<INDIRECT_CALL>"
                        })

        # Phase 3: Intra-Function Analysis
        func_data_map = {}
        for func in all_funcs:
            f_name = func.getName()
            debug_print("Analyzing function: %s" % f_name)

            func_dict = {
                "name": f_name,
                "address": str(func.getEntryPoint()),
                "calls": call_graph.get(f_name, []),
                "called_by": [],
                "parameters": {p.getName(): p.getDataType().getName() for p in func.getParameters()},
                "variables": {v.getName(): {"type": v.getDataType().getName(), "refs": []}
                            for v in func.getLocalVariables()},
                "cfg": [],
                "disassembly": [],
                "memory_accesses": [],
                "decompiled": "",
                "high_function": {"local_symbols": []},
                "taintInfo": {"taintedVars": [], "taintedParams": [], "returnsTaintedPointer": False}
            }

            # Called-by
            refs_to_func = refMgr.getReferencesTo(func.getEntryPoint())
            for ref in refs_to_func:
                if ref.getReferenceType() == RefType.UNCONDITIONAL_CALL:
                    caller = fm.getFunctionContaining(ref.getFromAddress())
                    if caller:
                        func_dict["called_by"].append({
                            "name": caller.getName(),
                            "address": str(ref.getFromAddress())
                        })

            # CFG
            bbm = BasicBlockModel(program)
            blocks = bbm.getCodeBlocksContaining(func.getBody(), monitor)
            for block in blocks:
                block_dict = {"address": str(block.getFirstStartAddress()), "successors": []}
                flow_iter = block.getDestinations(monitor)
                while flow_iter.hasNext():
                    block_dict["successors"].append(str(flow_iter.next().getDestinationAddress()))
                func_dict["cfg"].append(block_dict)

            # Disassembly & Memory Accesses
            instr_iter = program.getListing().getInstructions(func.getBody(), True)
            for instr in instr_iter:
                addr = str(instr.getAddress())
                ops = [instr.getDefaultOperandRepresentation(i) for i in range(instr.getNumOperands())]
                instr_str = instr.getMnemonicString() + " " + ", ".join(ops)
                func_dict["disassembly"].append({"address": addr, "instruction": instr_str.strip()})
                if instr.getMnemonicString().lower() in ("mov", "lea", "movs", "movzx", "movsx"):
                    for op in ops:
                        if "[" in op:
                            func_dict["memory_accesses"].append({"address": addr, "operand": op})

            # Decompile
            decomp_result = decompiler.decompileFunction(func, 30, monitor)
            if decomp_result and decomp_result.getDecompiledFunction():
                func_dict["decompiled"] = decomp_result.getDecompiledFunction().getC()

            # High Function Analysis
            if decomp_result:
                hf = decomp_result.getHighFunction()
                if hf:
                    lsm = hf.getLocalSymbolMap()
                    if lsm:
                        symbol_map = {}
                        varnode_to_sym = {}
                        for hs in lsm.getSymbols():
                            sname = hs.getName()
                            dt = hs.getDataType()
                            dt_str = dt.getName() if dt else "unknown"
                            storage_info = {"type": "UNKNOWN"}
                            hv = hs.getHighVariable()
                            if hv and hv.getInstances():
                                rep_vn = hv.getRepresentative()
                                addr = rep_vn.getAddress()
                                space = addr.getAddressSpace()
                                if space.isRegisterSpace():
                                    storage_info["type"] = "REGISTER"
                                    reg = program.getRegister(addr)
                                    storage_info["name"] = reg.getName() if reg else "UNKNOWN_REGISTER"
                                elif space.isStackSpace():
                                    offset = addr.getOffset()
                                    storage_info["type"] = "STACK"
                                    storage_info["offset"] = hex(offset) if offset >= 0 else hex(offset & 0xffffffffffffffff)
                                    debug_print("Stack var %s at offset %s" % (sname, storage_info["offset"]))
                                else:
                                    storage_info["type"] = "MEM"
                                    storage_info["address"] = str(addr)
                            symbol_map[sname] = {
                                "data_type": dt_str,
                                "storage": storage_info,
                                "pointer": dt_str.endswith("*"),
                                "tainted": False,
                                "definition": None,
                                "uses": []
                            }
                            if hv:
                                for inst in hv.getInstances():
                                    varnode_to_sym[inst] = sname
            
                        # Mark pointer params as tainted
                        for p_name in func_dict["parameters"]:
                            if p_name in symbol_map and symbol_map[p_name]["pointer"]:
                                symbol_map[p_name]["tainted"] = True
                                func_dict["taintInfo"]["taintedParams"].append(p_name)
                                debug_print("Parameter %s marked tainted" % p_name)
            
                        # BFS Taint with Enhanced CALL Handling
                        pcode_ops = list(hf.getPcodeOps())
                        for _ in range(8):  # Keep the iterative propagation
                            changed = False
                            for pc_op in pcode_ops:
                                addr = str(pc_op.getSeqnum().getTarget())
                                inputs = [varnode_to_sym.get(pc_op.getInput(i)) for i in range(pc_op.getNumInputs())]
                                debug_print("Pcode at %s: %s, inputs: %s, output: %s" % (
                                    addr, pc_op.getMnemonic(), inputs, varnode_to_sym.get(pc_op.getOutput())
                                ))
                                out_vn = pc_op.getOutput()
                                if out_vn and any_input_tainted(pc_op, varnode_to_sym, symbol_map):
                                    out_sym = varnode_to_sym.get(out_vn)
                                    if out_sym and not symbol_map[out_sym]["tainted"]:
                                        symbol_map[out_sym]["tainted"] = True
                                        changed = True
                                        debug_print("Tainting %s at %s (output)" % (out_sym, addr))
                                # Enhanced CALL taint: taint first arg if any input is tainted
                                if "CALL" in pc_op.getMnemonic():
                                    if any_input_tainted(pc_op, varnode_to_sym, symbol_map):
                                        out_sym = varnode_to_sym.get(pc_op.getInput(0))  # First arg (e.g., buf)
                                        if out_sym and not symbol_map[out_sym]["tainted"]:
                                            symbol_map[out_sym]["tainted"] = True
                                            changed = True
                                            debug_print("Tainting %s from CALL at %s (P-code)" % (out_sym, addr))
            
                        # Disassembly-Driven Taint and Uses
                        instr_iter = program.getListing().getInstructions(func.getBody(), True)
                        stack_vars = {sname: s_info["storage"]["offset"] for sname, s_info in symbol_map.items() if s_info["storage"]["type"] == "STACK"}
                        for instr in instr_iter:
                            addr = str(instr.getAddress())
                            if instr.getMnemonicString() == "CALL":
                                pc_op = next((op for op in pcode_ops if str(op.getSeqnum().getTarget()) == addr), None)
                                if pc_op:
                                    inputs = [varnode_to_sym.get(pc_op.getInput(i)) for i in range(pc_op.getNumInputs())]
                                    if any_input_tainted(pc_op, varnode_to_sym, symbol_map):
                                        for sname in stack_vars:
                                            # Check if this instruction references the stack offset of a variable
                                            ops = instr.getOpObjects(0)  # First operand (destination)
                                            if any(str(op).find(stack_vars[sname]) != -1 for op in ops):
                                                if not symbol_map[sname]["tainted"]:
                                                    symbol_map[sname]["tainted"] = True
                                                    debug_print("Tainting %s from CALL at %s (disassembly)" % (sname, addr))
                                                symbol_map[sname]["uses"].append({"address": addr, "mnemonic": "CALL"})
                                                debug_print("Use of %s at %s (CALL via disassembly)" % (sname, addr))
            
                        # Enhanced Uses Tracking
                        for sname in symbol_map:
                            varnodes = [vn for vn, nm in varnode_to_sym.items() if nm == sname]
                            debug_print("Tracking uses for %s, varnodes: %d" % (sname, len(varnodes)))
                            for pc_op in pcode_ops:
                                addr = str(pc_op.getSeqnum().getTarget())
                                for i in range(pc_op.getNumInputs()):
                                    in_vn = pc_op.getInput(i)
                                    if in_vn in varnodes:
                                        symbol_map[sname]["uses"].append({
                                            "address": addr,
                                            "mnemonic": str(pc_op.getMnemonic())
                                        })
                                        debug_print("Use of %s at %s (input)" % (sname, addr))
                                # CALLs: track first arg as used
                                if "CALL" in pc_op.getMnemonic() and pc_op.getNumInputs() > 0:
                                    first_input = pc_op.getInput(0)
                                    if first_input in varnodes:
                                        symbol_map[sname]["uses"].append({
                                            "address": addr,
                                            "mnemonic": "CALL"
                                        })
                                        debug_print("Use of %s at %s (CALL first arg)" % (sname, addr))
            
                        # Finalize local_symbols
                        func_dict["high_function"]["local_symbols"] = [
                            {
                                "name": s_n,
                                "data_type": s_info["data_type"],
                                "storage": s_info["storage"],
                                "pointer": s_info["pointer"],
                                "tainted": s_info["tainted"],
                                "definition": s_info["definition"],
                                "uses": list({u["address"]: u for u in s_info["uses"]}.values())
                            } for s_n, s_info in symbol_map.items()
                        ]
                        func_dict["taintInfo"]["taintedVars"] = [
                            s_n for s_n, s_info in symbol_map.items()
                            if s_info["tainted"] and s_n not in func_dict["parameters"]
                        ]

            func_data_map[f_name] = func_dict

        # Phase 5: Output JSON
        with open(OUTPUT_FILE, "w") as fp:
            json.dump({"functions": list(func_data_map.values())}, fp, indent=2)
        print("[+] Analysis complete. Output at %s" % OUTPUT_FILE)

        with open("data.json", "w") as fp:
            json.dump({"functions": list(func_data_map.values())}, fp, indent=2)
        print("[+] Analysis complete. Output at %s" % "data.json")


    except Exception as e:
        print("[!] Error: %s" % str(e))
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
