#!/usr/bin/env python3
"""Any binary -> C header with a byte array. Usage: bin_header.py <in> <out> <var>"""
import sys
from pathlib import Path


def main(inp: str, out: str, var: str) -> int:
    raw = Path(inp).read_bytes()
    if not raw:
        print(f"empty input {inp}", file=sys.stderr)
        return 1
    lines = [
        f"// generated from {Path(inp).name} — do not hand edit",
        "#pragma once",
        f"constexpr unsigned {var}Size = {len(raw)};",
        f"constexpr unsigned char {var}[] = {{",
    ]
    for i in range(0, len(raw), 16):
        chunk = raw[i : i + 16]
        lines.append("    " + " ".join(f"0x{b:02x}," for b in chunk))
    lines.append("};")
    Path(out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{var}: {len(raw)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3]))
