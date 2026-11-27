#!/usr/bin/env python3
"""
force_call.py — invoke a function inside a binary that the program itself
never calls, using nothing but the ptrace(2) syscall (no gdb required).

Typical CTF use case: a binary ships a function like win()/print_flag()/
backdoor() that is never reached by normal control flow. This tool runs
the binary, stops it at a safe point (after startup, before any of its own
"real" logic executes), then redirects execution straight into the target
function — optionally with your own integer/string arguments.

Works on both non-PIE and PIE x86-64 ELF binaries (PIE base is resolved
automatically via /proc/<pid>/maps once the process is running).

Usage:
    ./force_call.py BINARY --function NAME [--args A,B,C] [--break-at WHERE]
    ./force_call.py BINARY --address 0xdeadbeef [--args A,B,C]

Examples:
    # Resolve "win" from the symbol table, call it with no arguments
    ./force_call.py ./chall --function win

    # Call a function at a known offset, passing one integer argument
    ./force_call.py ./chall --address 0x4011a0 --args 42

    # Call it with a string argument (written into the child's own memory)
    ./force_call.py ./chall --function backdoor --args "/bin/sh"

    # By default, the breakpoint is main() (falling back to the raw ELF
    # entry point only if main() can't be resolved). Override it with
    # --break-at if you want to stop somewhere else instead
    ./force_call.py ./chall --function win --break-at _start
"""

import argparse
import ctypes
import os
import re
import struct
import subprocess
import sys

libc = ctypes.CDLL("libc.so.6", use_errno=True)

# CRITICAL: without explicit argtypes, ctypes assumes every argument to a
# C function is a 32-bit int. ptrace's `addr` and `data` parameters are
# pointer-sized (64-bit on x86-64) — without this declaration, any address
# or data word above 0xFFFFFFFF gets silently truncated, corrupting every
# memory read/write this tool performs.
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long

# --- ptrace request numbers (x86-64 Linux) -------------------------------
PTRACE_TRACEME = 0
PTRACE_PEEKTEXT = 1
PTRACE_POKETEXT = 4
PTRACE_CONT = 7
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13

# --- struct user_regs_struct, x86-64, in declaration order ---------------
REG_FIELDS = [
    "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8",
    "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags",
    "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs", "gs",
]

# Argument-passing order for the System V AMD64 calling convention.
ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]


class UserRegsStruct(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in REG_FIELDS]


# ---------------------------------------------------------------- ptrace --

def ptrace(request, pid, addr, data):
    """Thin wrapper. `addr` and `data` are plain Python ints (or a ctypes
    byref(...) for GETREGS/SETREGS) — libc.ptrace.argtypes (set above)
    ensures these are never truncated to 32 bits."""
    ctypes.set_errno(0)
    result = libc.ptrace(request, pid, addr, data)
    err = ctypes.get_errno()
    if result == -1 and err != 0:
        raise OSError(err, os.strerror(err))
    return result


def get_regs(pid):
    regs = UserRegsStruct()
    ptrace(PTRACE_GETREGS, pid, 0, ctypes.byref(regs))
    return regs


def set_regs(pid, regs):
    ptrace(PTRACE_SETREGS, pid, 0, ctypes.byref(regs))


def peek_word(pid, addr):
    ctypes.set_errno(0)
    word = libc.ptrace(PTRACE_PEEKTEXT, pid, addr, 0)
    err = ctypes.get_errno()
    if word == -1 and err != 0:
        raise OSError(err, os.strerror(err))
    return word & 0xFFFFFFFFFFFFFFFF


def poke_word(pid, addr, word):
    ptrace(PTRACE_POKETEXT, pid, addr, word & 0xFFFFFFFFFFFFFFFF)


def write_bytes(pid, addr, data):
    """Write an arbitrary byte string into the tracee's memory."""
    padded = data + b"\x00" * ((-len(data)) % 8)
    for i in range(0, len(padded), 8):
        word = struct.unpack("<Q", padded[i:i + 8])[0]
        poke_word(pid, addr + i, word)


# ------------------------------------------------------------- ELF info --

def read_elf_header(path):
    """Minimal ELF header parse: entry point + ET_EXEC/ET_DYN, no deps."""
    with open(path, "rb") as f:
        data = f.read(64)
    if data[:4] != b"\x7fELF":
        sys.exit("error: not an ELF file")
    ei_class = data[4]
    if ei_class != 2:
        sys.exit("error: only 64-bit ELF binaries are supported")
    e_type = struct.unpack_from("<H", data, 16)[0]
    e_entry = struct.unpack_from("<Q", data, 24)[0]
    is_pie = (e_type == 3)   # ET_DYN == 3, ET_EXEC == 2
    return e_entry, is_pie


def resolve_symbol(path, name):
    """Resolve a function's link-time address via `nm`. Returns None if
    not found (e.g. the binary is stripped, or it's a dynamic-only symbol
    not covered by a plain `nm` pass)."""
    for cmd in (["nm", path], ["nm", "-D", path]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, check=False).stdout
        except FileNotFoundError:
            continue
        for line in out.splitlines():
            m = re.match(r"^([0-9a-fA-F]+)\s+\S\s+" + re.escape(name) + r"$", line)
            if m:
                return int(m.group(1), 16)
    return None


def find_load_base(pid, binary_path):
    """For a PIE binary, find its runtime load base from /proc/<pid>/maps."""
    real_path = os.path.realpath(binary_path)
    with open(f"/proc/{pid}/maps") as f:
        for line in f:
            if real_path in line:
                return int(line.split("-", 1)[0], 16)
    sys.exit("error: could not find the binary's own mapping in /proc/<pid>/maps")


# ------------------------------------------------------------- the tool --

def parse_args(raw):
    """Turn a comma-separated --args string into a list of ints/strings."""
    if not raw:
        return []
    out = []
    for item in raw.split(","):
        item = item.strip()
        try:
            out.append(int(item, 0))      # accepts 0x.. / decimal
        except ValueError:
            out.append(item)              # treat as a string argument
    return out


def main():
    parser = argparse.ArgumentParser(
        description="Invoke a function a binary never calls on its own, via raw ptrace.")
    parser.add_argument("binary", help="path to the target ELF binary")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--function", help="function name to resolve and call")
    target.add_argument("--address", help="function address (hex) to call directly")
    parser.add_argument("--args", default="", help="comma-separated arguments, e.g. 1,2,/bin/sh")
    parser.add_argument("--break-at", default=None,
                         help="symbol or hex address to stop at before redirecting "
                              "(default: main(), falling back to the ELF entry point "
                              "/ _start if main() can't be resolved, e.g. on a "
                              "stripped binary)")
    parser.add_argument("--timeout", type=float, default=5.0,
                         help="seconds to wait for the child's output before giving up")
    ns = parser.parse_args()

    binary = os.path.abspath(ns.binary)
    e_entry, is_pie = read_elf_header(binary)
    print(f"[*] {binary}: {'PIE' if is_pie else 'non-PIE'}, entry = 0x{e_entry:x}")

    # Resolve the target function's link-time address.
    if ns.function:
        link_addr = resolve_symbol(binary, ns.function)
        if link_addr is None:
            sys.exit(f"error: could not resolve symbol '{ns.function}' (stripped binary?)")
    else:
        link_addr = int(ns.address, 16)

    # Resolve where to break, in link-time terms.
    #
    # Prefer main() as the default breakpoint over the raw ELF entry point.
    # Redirecting execution before __libc_start_main finishes its own setup
    # (TLS initialization, stdio/locale setup) has been observed, on some
    # glibc builds, to silently break calls like printf inside the target
    # function -- no crash message, just missing output. By the time main()
    # is reached, that setup is guaranteed complete. Entry-point redirection
    # remains available as an explicit choice (--break-at _start) or as a
    # fallback for stripped binaries where main() can't be resolved by name.
    if ns.break_at is None:
        break_link_addr = resolve_symbol(binary, "main")
        if break_link_addr is None:
            print("[!] warning: could not resolve 'main' (stripped binary?); "
                  "falling back to the ELF entry point. If the target function's "
                  "own output comes up empty, try passing an explicit "
                  "--break-at 0x... further into the program's startup.")
            break_link_addr = e_entry
    elif ns.break_at.startswith("0x"):
        break_link_addr = int(ns.break_at, 16)
    else:
        break_link_addr = resolve_symbol(binary, ns.break_at)
        if break_link_addr is None:
            sys.exit(f"error: could not resolve break symbol '{ns.break_at}'")

    call_args = parse_args(ns.args)

    # --- launch the tracee -------------------------------------------------
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_fd)
        os.dup2(write_fd, 1)
        os.dup2(write_fd, 2)
        ptrace(PTRACE_TRACEME, 0, 0, 0)
        os.execv(binary, [binary])
        os._exit(1)

    os.close(write_fd)
    os.waitpid(pid, 0)   # initial post-exec SIGTRAP

    base = find_load_base(pid, binary) if is_pie else 0
    if is_pie:
        print(f"[*] resolved PIE load base: 0x{base:x}")

    target_addr = base + link_addr
    break_addr = base + break_link_addr
    print(f"[*] target function runtime address: 0x{target_addr:x}")
    print(f"[*] breaking at runtime address:      0x{break_addr:x}")

    # --- plant the breakpoint and run until we hit it -----------------------
    original_word = peek_word(pid, break_addr)
    poke_word(pid, break_addr, (original_word & ~0xFF) | 0xCC)

    ptrace(PTRACE_CONT, pid, 0, 0)
    _, status = os.waitpid(pid, 0)
    if os.WIFEXITED(status):
        sys.exit("error: the process exited before reaching the breakpoint")
    if not os.WIFSTOPPED(status):
        sys.exit("error: unexpected wait status while reaching the breakpoint")

    # Restore the original instruction and roll RIP back onto it.
    poke_word(pid, break_addr, original_word)
    regs = get_regs(pid)
    regs.rip = break_addr

    # --- set up call arguments ----------------------------------------------
    # Scratch space for string arguments: well below the current stack
    # pointer, far enough down that the target function's OWN stack usage
    # can't clobber it before it reads the argument. Empirically, 0x400
    # bytes is NOT enough margin — a called function like printf can use
    # more stack internally than that before it ever dereferences the
    # string, silently corrupting it first. 0x2000 (8 KB) is a comfortable,
    # tested safety margin.
    scratch = regs.rsp - 0x2000
    for i, value in enumerate(call_args[:len(ARG_REGS)]):
        if isinstance(value, str):
            encoded = value.encode() + b"\x00"
            write_bytes(pid, scratch, encoded)
            setattr(regs, ARG_REGS[i], scratch)
            scratch += len(encoded) + (-len(encoded) % 8)
        else:
            setattr(regs, ARG_REGS[i], value & 0xFFFFFFFFFFFFFFFF)

    # Redirect execution straight into the target function.
    regs.rip = target_addr
    set_regs(pid, regs)

    print("[*] redirecting execution now...\n" + "-" * 50)
    ptrace(PTRACE_CONT, pid, 0, 0)

    # --- collect output ------------------------------------------------------
    os.set_blocking(read_fd, False)
    import select
    deadline_reader = select.poll()
    deadline_reader.register(read_fd, select.POLLIN)
    output = b""
    while True:
        events = deadline_reader.poll(int(ns.timeout * 1000))
        if not events:
            break
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        output += chunk

    sys.stdout.buffer.write(output)
    print("-" * 50)

    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except (ProcessLookupError, ChildProcessError):
        pass


if __name__ == "__main__":
    if sys.platform != "linux":
        sys.exit("error: this tool relies on Linux's ptrace(2) and only runs on Linux")
    main()
