# Pwn-Tools-Custom

Small custom tools I've built to speed up recurring tasks in binary exploitation / CTF pwn challenges. Each tool lives in its own folder with its own README.

## Tools

| Tool | Description |
|---|---|
| [`libc-identify`](./libc-identify) | Identifies and downloads the exact remote libc build from a single leaked symbol address, via the `libc.rip` API. |
| [`io_buffered`](./io_buffered) | A tiny, dependency-free, pwntools-style I/O layer for talking to a local process or a remote TCP/TLS service. |
| [`force_call`](./force_call) | A GDB-Free Way to Invoke Hidden Functions in CTF Binaries, via Raw `ptrace` |

More tools will be added here as I build them.

## License

MIT — see [LICENSE](./LICENSE).
