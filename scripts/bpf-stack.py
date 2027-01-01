#!/usr/bin/env python3
"""Rootless BPF stack frame & call-chain analyzer using llvm-objdump -dr."""

import os
import re
import shutil
import subprocess
import sys

BPF_STACK_LIMIT = 512

RE_SECTION = re.compile(r"^Disassembly of section ([^:]+):$")
RE_FUNC = re.compile(r"^([0-9a-fA-F]+) <([^>]+)>:$")
RE_INSN = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2}){7})\s+(.*)$")
RE_RELOC = re.compile(r"^\s*[0-9a-fA-F]+:\s+R_BPF_64_32\s+(\S+)$")
RE_STACK = re.compile(r"r10\s*-\s*(0x[0-9a-fA-F]+|\d+)")
RE_CALL_IMM = re.compile(r"^call\s+(-?0x[0-9a-fA-F]+|-?\d+)\b")


def detect_loop_kind(lines, fn_stack) -> str:
    if any("bpf_iter_num_new" in line for line in lines):
        return "bpf_for"
    if "process_rule" in fn_stack or "filter_loop_cb" in fn_stack:
        return "bpf_loop"
    return "bounded"


def analyze_object(obj_path: str, objdump: str, top_funcs: int, top_chains: int, label: str = "") -> int:
    if not os.path.isfile(obj_path):
        print(f"[ERROR] BPF object not found: {obj_path}", file=sys.stderr)
        return 1

    proc = subprocess.run(
        [objdump, "-dr", obj_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        print(proc.stderr.strip() or f"[ERROR] {objdump} failed on {obj_path}", file=sys.stderr)
        return 1

    lines = proc.stdout.splitlines()

    # Pass 1: collect functions, section/offset map, and per-function max stack offset.
    sec_addr_to_fn = {}
    fn_sec = {}
    fn_stack = {}
    cur_sec = None
    cur_fn = None

    for line in lines:
        m = RE_SECTION.match(line)
        if m:
            cur_sec = m.group(1)
            cur_fn = None
            continue
        m = RE_FUNC.match(line)
        if m:
            addr = int(m.group(1), 16)
            cur_fn = m.group(2)
            fn_sec[cur_fn] = cur_sec
            fn_stack.setdefault(cur_fn, 0)
            sec_addr_to_fn[(cur_sec, addr)] = cur_fn
            continue
        if cur_fn is not None:
            for off in RE_STACK.findall(line):
                val = int(off, 0)
                if val > fn_stack[cur_fn]:
                    fn_stack[cur_fn] = val

    # Pass 2: collect BPF-to-BPF subprogram call edges (opcode 85 10).
    edges = {fn: set() for fn in fn_stack}
    cur_sec = None
    cur_fn = None
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        m = RE_SECTION.match(line)
        if m:
            cur_sec = m.group(1)
            cur_fn = None
            i += 1
            continue
        m = RE_FUNC.match(line)
        if m:
            cur_fn = m.group(2)
            i += 1
            continue
        if cur_fn is not None:
            im = RE_INSN.match(line)
            if im:
                insn_idx = int(im.group(1), 10)
                raw_bytes = im.group(2).split()
                asm = im.group(3).strip()
                # BPF_JMP | BPF_CALL with src_reg == 1 (BPF_PSEUDO_CALL) -> 85 10
                if len(raw_bytes) >= 2 and raw_bytes[0].lower() == "85" and raw_bytes[1].lower() == "10":
                    cm = RE_CALL_IMM.match(asm)
                    imm = int(cm.group(1), 0) if cm else None
                    target = None
                    if i + 1 < n:
                        rm = RE_RELOC.match(lines[i + 1])
                        if rm:
                            sym = rm.group(1)
                            if sym in fn_stack:
                                target = sym
                            elif imm is not None:
                                target = sec_addr_to_fn.get((sym, (imm + 1) * 8))
                    if target is None and imm is not None:
                        target = sec_addr_to_fn.get((cur_sec, (insn_idx + 1 + imm) * 8))
                    if target is not None and target in fn_stack:
                        edges[cur_fn].add(target)
        i += 1

    tag = label or detect_loop_kind(lines, fn_stack)
    print(f"=== BPF Stack Report: {obj_path} [{tag}] ===")
    print(f"Top {top_funcs} single-function frames (raw r10 offsets):")
    for fn, sz in sorted(fn_stack.items(), key=lambda kv: (-kv[1], kv[0]))[:top_funcs]:
        print(f"  {sz:4d} B  {fn}")

    # Entry points: standard program names first, otherwise non-.text sections.
    entries = [name for name in ("xdp_prog_main", "xdpfw_sockops", "xdpfw_udp_tx", "xdpfw_udp_rx", "xdpfw_udp_new") if name in fn_stack]
    if not entries:
        entries = sorted(fn for fn, sec in fn_sec.items() if sec and sec != ".text")

    for entry in entries:
        chains = []

        def dfs(node, path, total):
            callees = sorted(edges.get(node, ()))
            progressed = False
            for nxt in callees:
                if nxt in path:
                    continue
                progressed = True
                dfs(nxt, path + [nxt], total + fn_stack[nxt])
            if not progressed:
                chains.append((total, path))

        dfs(entry, [entry], fn_stack[entry])
        chains.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
        peak = chains[0][0] if chains else fn_stack[entry]
        print(f"\nDeepest call chains from {entry} (raw peak {peak}/{BPF_STACK_LIMIT} B, {BPF_STACK_LIMIT - peak} B left):")
        for total, path in chains[:top_chains]:
            parts = " -> ".join(f"{fn} ({fn_stack[fn]})" for fn in path)
            left = BPF_STACK_LIMIT - total
            print(f"  {total:3d}/{BPF_STACK_LIMIT} B ({left:3d} B left)  {parts}")

    print("\nNote: sums raw per-function r10 offsets; verify final kernel stack depth with 'sudo make check-verifier'.")
    return 0


def main() -> int:
    objdump = os.environ.get("OBJDUMP") or shutil.which("llvm-objdump") or "llvm-objdump"
    top_funcs = int(os.environ.get("STACK_TOP_FUNCS", "10"))
    top_chains = int(os.environ.get("STACK_TOP_CHAINS", "5"))
    args = sys.argv[1:]
    label = ""
    objs = []
    i = 0
    while i < len(args):
        if args[i] == "--label" and i + 1 < len(args):
            label = args[i + 1]
            i += 2
        else:
            objs.append(args[i])
            i += 1
    objs = objs or ["build/xdp/xdp_prog.o"]
    rc = 0
    for idx, obj in enumerate(objs):
        if idx > 0:
            print()
        rc |= analyze_object(obj, objdump, top_funcs, top_chains, label if len(objs) == 1 else "")
    return rc


if __name__ == "__main__":
    sys.exit(main())
