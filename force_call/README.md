<div align="center">

# 🎯 force_call

### A GDB-Free Way to Invoke Hidden Functions in CTF Binaries, via Raw `ptrace`

![Language](https://img.shields.io/badge/language-Python%203-blue?style=for-the-badge)
![Platform](https://img.shields.io/badge/platform-Linux%20x86--64-0078D6?style=for-the-badge)
![Dependencies](https://img.shields.io/badge/dependencies-zero-2ea043?style=for-the-badge)
![Technique](https://img.shields.io/badge/technique-ptrace(2)-orange?style=for-the-badge)

*Every CTF "hidden win function" writeup eventually says the same thing: "just call it with gdb." This does exactly that, without needing gdb installed at all.*

</div>

---

## 📌 What This Is

A surprisingly common class of reverse-engineering / pwn challenge ships a function (`win()`, `print_flag()`, `backdoor()`, `yes_print_the_flag()`...) that the program itself **never calls** — it's reachable code, just unreachable through the program's own logic. The usual fix is firing up `gdb`, breaking at `main`, and running `call target_function()`.

`force_call.py` does the exact same thing, but built directly on the `ptrace(2)` syscall via Python's `ctypes` — **no `gdb` binary required at all**. That matters in minimal containers, CI runners, or any environment where installing/invoking a full debugger isn't an option, but Python always is.

```bash
./force_call.py ./challenge --function win
```

```
[*] ./challenge: non-PIE, entry = 0x401090
[*] target function runtime address: 0x401176
[*] breaking at runtime address:      0x401090
[*] redirecting execution now...
--------------------------------------------------
WIN CALLED with code=0
--------------------------------------------------
```

---

## ✨ Features

- **Zero dependencies** — standard library only (`ctypes`, `argparse`, `struct`, `subprocess`). No `pwntools`, no `pyelftools`, no `gdb`.
- **PIE-aware** — automatically detects whether the binary is PIE (`ET_DYN`) or not (`ET_EXEC`) from the raw ELF header, and resolves the real runtime load base from `/proc/<pid>/maps` when needed.
- **Symbol resolution** — pass `--function NAME` and it shells out to `nm` to find the address; or skip that entirely with `--address 0x...` for stripped binaries.
- **Argument passing** — supports both integer and string arguments, following the System V AMD64 calling convention (`rdi, rsi, rdx, rcx, r8, r9`). String arguments are written directly into the target process's own memory.
- **Configurable breakpoint** — by default, execution is redirected right at the ELF entry point (`_start`), before any of the binary's own code runs. Pass `--break-at main` (or any symbol/address) to let more of the program's own logic execute first.

---

## 🧭 How It Works

```mermaid
flowchart TD
    A["fork the process"] --> B["child: ptrace(PTRACE_TRACEME)\nthen execve the target binary"]
    B --> C["parent: waitpid --\ncatches the initial post-exec SIGTRAP"]
    C --> D["parent: resolve the PIE base (if any)\nvia /proc/pid/maps"]
    D --> E["parent: plant a single 0xCC breakpoint\nat the chosen break point"]
    E --> F["parent: PTRACE_CONT --\nchild runs its own startup normally"]
    F --> G["parent: catches the SIGTRAP\nfrom hitting the planted breakpoint"]
    G --> H["parent: restore the original byte,\nwrite any string arguments into\nscratch memory, set argument registers"]
    H --> I["parent: set RIP directly to\nthe target function's address"]
    I --> J["parent: PTRACE_CONT one more time"]
    J --> K(["target function runs to completion --\noutput captured and printed"])

    style E fill:#9e6a03,color:#fff
    style I fill:#da3633,color:#fff
    style K fill:#2ea043,color:#fff
```

This mirrors exactly what GDB's `call target_function()` does internally — stop the process, manipulate its registers/memory, redirect `RIP`, resume — just implemented directly on the kernel interface GDB itself is built on.

---

## 🚀 Usage

```bash
./force_call.py BINARY --function NAME [--args A,B,C] [--break-at WHERE] [--timeout N]
./force_call.py BINARY --address 0xADDR [--args A,B,C] [--break-at WHERE] [--timeout N]
```

| Flag | Meaning |
|---|---|
| `--function NAME` | Resolve `NAME`'s address via `nm` (requires an unstripped binary, or the symbol present in the dynamic symbol table) |
| `--address 0x...` | Call this exact address directly — works even on stripped binaries |
| `--args A,B,C` | Comma-separated arguments. Each is parsed as an integer (decimal or `0x` hex) if possible, otherwise treated as a string and written into the target's own memory |
| `--break-at WHERE` | A symbol name or `0x`-prefixed address to stop at before redirecting. Defaults to the ELF entry point (`_start`), which works even on stripped binaries |
| `--timeout N` | Seconds to wait for output after redirecting (default: `5.0`) |

### Examples

```bash
# Simplest case: call a known function with no arguments
./force_call.py ./chall --function win

# Pass one integer argument
./force_call.py ./chall --function check_password --args 1337

# Pass a string argument (e.g. invoking a system()-like function)
./force_call.py ./chall --function run_command --args "/bin/sh"

# Multiple arguments, mixed types
./force_call.py ./chall --address 0x4011a0 --args 10,hello,0x1337

# Let main() run first (e.g. to see the program's own output before
# the hidden function's), instead of redirecting at the very start
./force_call.py ./chall --function win --break-at main

# Works on PIE binaries with no extra flags — the load base is
# resolved automatically
./force_call.py ./pie_chall --function win

# Works on stripped binaries, as long as you know the address
./force_call.py ./stripped_chall --address 0x401176
```

---

## ⚠️ Known Limitations

- **Linux x86-64 only.** The `ptrace` register layout, calling convention, and syscall numbers used here are specific to this platform.
- **String-argument scratch space is fixed at `rsp - 0x2000`.** This was empirically tested to be safely clear of a called function's own stack usage (an earlier, smaller margin was found to be corrupted by `printf`'s internal stack frame before it even read the argument) — but an unusually stack-hungry target function could in principle still collide with it. If you hit corrupted string arguments, this is the first place to look.
- **No support for floating-point / vector-register arguments.** Only the six integer argument registers are populated.
- **The default breakpoint (the ELF entry point) means any output the program would normally produce in `main()` is skipped**, since execution never reaches there unless `--break-at` says otherwise.
- **PIE base resolution depends on matching the binary's real path inside `/proc/<pid>/maps`** — this works for a direct, local invocation but hasn't been tested against more exotic setups (binaries invoked through a wrapper script, symlinked paths, etc.).

---

## 🛠️ Potential Future Additions

- Auto-detection of obfuscation-pass fingerprints in the symbol table (e.g. naming conventions characteristic of specific LLVM obfuscators), to flag "this function is probably flattened/encrypted, consider invoking it directly instead of statically reversing it."
- Optional `pyelftools`-based symbol resolution as a fallback when `nm` isn't available or the binary's symbol layout is unusual.
- Support for calling conventions beyond x86-64 (ARM64 in particular, given its prevalence in modern CTF challenge sets).

---

<div align="center">

⭐ If this tool helped you in a CTF, consider leaving a star.

</div>
