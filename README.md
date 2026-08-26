# fuzzer.py

A lightweight Python fuzzer (standard library only, no dependency to
install) for discovering stack buffer overflows in Linux or Windows
binaries, and automatically locating the offset that controls the crash —
the same principle as Metasploit's `msf-pattern_create` /
`msf-pattern_offset`, but built directly into the fuzzing loop.

## ⚠️ Responsible use

- Only test binaries you have permission to audit (your own programs, a
  CTF, an authorized lab).
- Deliberately vulnerable binaries, or ones of unknown origin, must be
  tested **inside a virtual machine or an isolated container**, never
  directly on the host machine: a controlled crash can, in the worst case,
  execute arbitrary code if the binary is actually exploited. See the
  [Isolation with Docker](#isolation-with-docker) section below.
- The script never launches anything through a shell (`shell=True` has
  been removed): the target binary's path and its arguments are passed
  as-is to the system, with no risk of command injection.

## Features

- **Three injection modes**: `stdin` (default), `argv` (the payload becomes
  a program argument) and `file` (the payload is written to a temporary
  file whose path is passed to the program).
- **Cross-platform crash detection**:
  - Linux/POSIX: signals (`SIGSEGV`, `SIGABRT`, `SIGBUS`, `SIGILL`, …) read
    directly from the process return code, with no reliance on a shell.
  - Windows: known NTSTATUS codes (`STATUS_ACCESS_VIOLATION`,
    `STATUS_STACK_BUFFER_OVERRUN`, `STATUS_STACK_OVERFLOW`, etc.).
  - **AddressSanitizer / UBSan / MSan** reports recognized and
    automatically prioritized (the most reliable of the three signals).
- **Unambiguous cyclic pattern** (à la `msf-pattern_create`): unlike a
  simple 4-byte counter, each 3-character block is unique across ~20,000
  bytes, so a captured address can only ever match a single offset.
- **Robust offset search**: tests 32- and 64-bit widths, little and big
  endian, against every address found in the program's output.
- **GDB fallback (`--gdb`, Linux)**: if the binary doesn't sanitize and
  produces no address in its output (the classic case of an
  uninstrumented `strcpy`/`gets`), the script relaunches the payload once
  under GDB to retrieve the actual crash address (backtrace frame #0),
  without which no offset can be computed.
- **Two search strategies**:
  - `linear` (default): tests every length in the range, exhaustive.
  - `binary`: binary search for the minimum crashing length —
    on the order of log(n) executions instead of n, assuming the crash is
    monotonic (once it crashes at length L, it crashes for every length
    above it). Reserve this for classic stack overflows; fall back to
    `linear` if the behavior isn't monotonic.
- **POSIX resource limits** (CPU, virtual memory, core dumps disabled)
  applied to the child process, to prevent a fuzzed binary from consuming
  the resources of the machine running it.
- **JSON report + crash corpus**: with `--output-dir`, every
  crash-triggering payload is saved (`crash_<length>.bin`, replayable
  as-is) and a `report.json` summarizes the entire campaign (exact
  command, return code, offsets found, timestamp).

## Requirements

- Python 3.8+ (no third-party package, standard library only).
- (Optional, Linux) `gdb` installed if you use `--gdb`.

## Quick usage

```bash
# Simple fuzzing via stdin (default mode)
python3 fuzzer.py ./my_binary

# With report and crash-payload saving
python3 fuzzer.py ./my_binary --output-dir ./results

# Fuzzing via command-line argument (argv)
python3 fuzzer.py ./my_binary --mode argv --min-length 10 --max-length 500 --step 10

# Fuzzing via file: {} is replaced with the temp file's path
python3 fuzzer.py ./my_parser --mode file --args "--input {}"

# Binary search (fast) + GDB fallback to find the exact offset
python3 fuzzer.py ./my_binary --search binary --gdb --max-length 2000 --output-dir ./results
```

The script exits with code `1` if at least one crash was detected, `0`
otherwise — handy for integrating it into a script or a CI pipeline.

## Main options

| Option | Description | Default |
|---|---|---|
| `target` | Path to the binary being tested (positional) | — |
| `--args` | Fixed arguments passed to the binary, `{}` = payload/file placeholder | (empty) |
| `--mode` | `stdin`, `argv` or `file` | `stdin` |
| `--min-length` / `--max-length` / `--step` | Range of lengths tested | `100` / `5000` / `100` |
| `--timeout` | Timeout per execution (seconds) | `5.0` |
| `--search` | `linear` (exhaustive) or `binary` (binary search, fast) | `linear` |
| `--continue-after-crash` | Don't stop at the first crash (`linear` mode) | disabled |
| `--output-dir` | Folder for the JSON report and crash payloads | none |
| `--memory-limit` | Virtual memory limit for the child process (MB, POSIX). **Leave at 0 for ASan/UBSan/MSan binaries** | `0` (disabled) |
| `--cpu-limit` | CPU limit for the child process (seconds, POSIX) | `10` |
| `--no-limits` | Disables all POSIX resource limits | disabled |
| `--gdb` | Relaunches under GDB on a crash with no usable address (Linux) | disabled |
| `-q`, `--quiet` | Minimal output | disabled |

> **Important — AddressSanitizer**: `--memory-limit` is disabled by
> default precisely because ASan reserves terabytes of virtual address
> space for its *shadow memory*. An active memory limit would make ASan's
> initialization fail and produce a crash on *every* execution, completely
> skewing the results. If you're testing an uninstrumented binary and want
> a memory safeguard, explicitly pass `--memory-limit 512` (or another
> value).

## Isolation with Docker

To test deliberately vulnerable binaries without risk to the host machine,
use a disposable Debian/Ubuntu container:

```dockerfile
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gdb python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
```

```bash
docker build -t fuzzer-sandbox .
docker run --rm --network none \
    -v "$(pwd):/work" \
    -w /work fuzzer-sandbox \
    python3 fuzzer.py ./vulnerable_binary --output-dir ./results
```

`--network none` cuts off all network access for the container (the fuzzed
binary can't exfiltrate anything or reach out), and `--rm` guarantees the
container is destroyed after the test. To use `--gdb`, add
`--cap-add=SYS_PTRACE --security-opt seccomp=unconfined` to the
`docker run` command (needed so GDB can properly disable ASLR).

## ⚠️ Known limitations

- Windows detection (NTSTATUS codes) is implemented from the official
  documentation but couldn't be validated on an actual Windows machine in
  this development environment (only Linux was available). Validate
  before critical use on Windows.
- `--search binary` mode assumes monotonic crash behavior (true for most
  simple stack overflows, false for bugs triggered at a precise length):
  use `linear` if there's any doubt about the nature of the bug.
- The `--gdb` fallback is Linux-only and only works if `gdb` is installed
  on the machine running the script.

## Sample JSON report

```json
{
  "target": "./vuln_stdin",
  "mode": "stdin",
  "search": "binary",
  "platform": "linux",
  "executions": 5,
  "elapsed_seconds": 0.32,
  "results": [
    {
      "length": 68,
      "returncode": -11,
      "is_crash": true,
      "description": "Killed by SIGSEGV (11)",
      "offsets": [
        {"address": "0x41346341", "offset": 72, "width": 4, "endianness": "little", "ambiguous": false}
      ]
    }
  ]
}
```
