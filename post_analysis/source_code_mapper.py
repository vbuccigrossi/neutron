import os
import subprocess
import re
import logging

logging.basicConfig(level=logging.ERROR)
logger = logging.getLogger(__name__)

class SourceCodeMapper:
    def __init__(self, binary_path: str, source_dir: str = None):
        self.binary_path = binary_path
        self.source_dir = source_dir
        self.symbol_map = {}
        self._load_symbol_info()
        print(f"[DEBUG] Initialized with source_dir: {self.source_dir}, symbol_map: {self.symbol_map}")

    def _load_symbol_info(self):
        """Load function symbols with sizes."""
        try:
            result = subprocess.run(["readelf", "--symbols", self.binary_path],
                                    capture_output=True, text=True)
            for line in result.stdout.splitlines():
                # Regex for capturing symbol number, address hex, size, and name
                match = re.search(r"(\d+):\s+([0-9a-f]+)\s+(\d+)\s+FUNC\s+\w+\s+\w+\s+\w+\s+(.+)", line)
                if match:
                    sym_num, addr, size, name = match.groups()
                    addr_int = int(addr, 16)
                    size_int = int(size)
                    self.symbol_map[addr_int] = {
                        "name": name.strip(),
                        "size": size_int,
                        "lines": {},
                        "file": "Unknown"
                    }
                    print(f"[DEBUG] Added symbol: {addr} -> {name.strip()} (size: {size})")
            print(f"[DEBUG] Symbol map after symbols: {self.symbol_map}")
        except Exception as e:
            logger.error(f"Failed to load symbol info: {e}")

    def map_address_to_source(self, address: str) -> dict:
        """Map an address to source file, line, and snippet."""
        addr_int = int(address, 16)
        addr_hex = address.lstrip("0") or "0"  # Just for printing/logging

        # 1) If everything in your symbol table is at ~0x1000..0x2000
        #    but your address is e.g. 0x1011af, subtract 0x100000
        if self.symbol_map:
            max_sym = max(a + info["size"] for a, info in self.symbol_map.items())
            # This threshold is somewhat arbitrary. If your addresses
            # are bigger than max_sym by more than, say, 0x1000, assume
            # there's a 0x100000 offset:
            if addr_int > max_sym + 0x1000:
                print(f"[DEBUG] Address {hex(addr_int)} is way above max symbol {hex(max_sym)}, subtracting 0x100000")
                addr_int -= 0x100000
                # Update the hex string for addr2line
                addr_hex = format(addr_int, 'x')

        print(f"[DEBUG] Mapping address: {address} -> {hex(addr_int)}")

        # 2) Find the containing or closest function in self.symbol_map
        closest_func = None
        for func_addr, info in self.symbol_map.items():
            func_end = func_addr + info["size"]
            if func_addr <= addr_int < func_end:
                closest_func = info
                break

        if not closest_func:
            # Fallback: find whichever symbol is just below this address
            min_diff = float("inf")
            for func_addr, info in self.symbol_map.items():
                diff = addr_int - func_addr
                if diff >= 0 and diff < min_diff:
                    min_diff = diff
                    closest_func = info

        if not closest_func:
            # If we still didn't find anything, no symbol
            return {
                "file": "Unknown",
                "line": 0,
                "function": "Unknown",
                "snippet": "No source mapping available"
            }

        func_name = closest_func["name"]

        # 3) Use addr2line to map address -> file:line
        result = subprocess.run(
            ["addr2line", "-e", self.binary_path, "-f", "-C", "-s", addr_hex],
            capture_output=True, text=True
        )
        lines = result.stdout.strip().splitlines()
        print(f"[DEBUG] addr2line output: {lines}")

        source_file = "Unknown"
        line_num = 0

        # Guard: if addr2line returned minimal or "??:0" / "??:?" data
        if len(lines) >= 2:
            file_line = lines[1].strip()
            # If the file_line is something like "??:0", "??:?", or doesn't have a colon, skip parsing
            if file_line not in ("??:0", "??:?") and ":" in file_line:
                file_part, line_part = file_line.rsplit(":", 1)
                # Only parse line_part if it's purely digits
                if line_part.isdigit():
                    source_file = file_part
                    line_num = int(line_part)
                    # If it's a relative path and we have a source_dir, make it absolute
                    if not os.path.isabs(source_file) and self.source_dir:
                        source_file = os.path.join(self.source_dir, source_file)

        snippet = "No snippet available"
        if source_file != "Unknown" and line_num > 0 and os.path.exists(source_file):
            try:
                with open(source_file, "r") as f:
                    raw_lines = f.readlines()
                    # Provide a small context
                    start = max(0, line_num - 3)
                    end = min(len(raw_lines), line_num + 2)
                    snippet = "".join(raw_lines[start:end]).strip()
            except Exception as e:
                logger.error(f"Failed to read {source_file}: {e}")

        return {
            "file": source_file,
            "line": line_num,
            "function": func_name,
            "snippet": snippet
        }

    def enhance_finding(self, finding: dict) -> dict:
        """Add source mapping to a finding dict that has an 'address' field."""
        address = finding.get("address", "0")
        source_info = self.map_address_to_source(address)
        finding["source_file"] = source_info["file"]
        finding["source_line"] = source_info["line"]
        finding["source_function"] = source_info["function"]
        finding["source_snippet"] = source_info["snippet"]
        return finding

