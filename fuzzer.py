#!/usr/bin/env python3
"""Binary fuzzer for stack buffer overflow discovery (stdin/argv/file input).

Sends cyclic patterns of increasing length to a target binary, detects crashes
(POSIX signals, Windows NTSTATUS exceptions, AddressSanitizer reports) and
locates the exact offset that controls the crash, the way msf-pattern_create /
msf-pattern_offset do.

Only target binaries you are authorized to test. Prefer running this inside an
isolated VM or container, especially for untrusted or knowingly vulnerable
binaries.
"""
import argparse
import json
import os
import re
import shlex
import shutil
import string
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

if os.name == "posix":
    import signal

    SIGNAL_NAMES = {s.value: s.name for s in signal.Signals}
else:
    SIGNAL_NAMES = {}

# NTSTATUS values commonly seen when a Windows process crashes.
WINDOWS_EXCEPTIONS = {
    0xC0000005: "STATUS_ACCESS_VIOLATION",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN",
    0xC0000417: "STATUS_INVALID_CRUCIAL_FLAG",
    0xC0000420: "STATUS_ASSERTION_FAILURE",
    0xC0000602: "STATUS_FAIL_FAST_EXCEPTION",
    0xC0000094: "STATUS_INTEGER_DIVIDE_BY_ZERO",
    0xC00000FD: "STATUS_STACK_OVERFLOW",
    0xC000001D: "STATUS_ILLEGAL_INSTRUCTION",
    0x80000003: "STATUS_BREAKPOINT",
}

ASAN_RE = re.compile(
    r"ERROR: (\w*Sanitizer): ([\w-]+).*?(?:on address (0x[0-9a-fA-F]+))?",
    re.DOTALL,
)
HEX_ADDR_RE = re.compile(r"0x([0-9a-fA-F]{4,16})")
GDB_SIGNAL_RE = re.compile(r"Program received signal SIG\w+[^\n]*\n0x([0-9a-fA-F]+)")
GDB_FRAME0_RE = re.compile(r"^#0\s+0x([0-9a-fA-F]+)", re.MULTILINE)

PLACEHOLDER = "{}"


class FuzzerError(Exception):
    pass


def generate_pattern(length):
    """Unique non-repeating pattern (same scheme as msf-pattern_create), so a
    captured address maps back to exactly one offset instead of a naive
    counter pattern that repeats every 4 bytes."""
    chunk = []
    for a in string.ascii_uppercase:
        for b in string.ascii_lowercase:
            for c in string.digits:
                chunk.append(f"{a}{b}{c}")
    base = "".join(chunk).encode()
    if length <= len(base):
        return base[:length]
    # Longer than the ~20k unique alphabet: cycle it. Offsets found beyond
    # the first cycle are ambiguous and reported as such.
    reps = length // len(base) + 1
    return (base * reps)[:length]


def find_offsets(pattern, value):
    """Search `pattern` for `value` packed as 4 or 8 bytes, little/big endian.
    Returns a list of (offset, width, endianness, ambiguous) tuples."""
    matches = []
    base_len = min(len(pattern), 20280)
    for width in (4, 8):
        try:
            needle_variants = [
                (value.to_bytes(width, "little"), "little"),
                (value.to_bytes(width, "big"), "big"),
            ]
        except OverflowError:
            continue
        for needle, endianness in needle_variants:
            start = 0
            while True:
                idx = pattern.find(needle, start)
                if idx == -1:
                    break
                ambiguous = len(pattern) > base_len
                matches.append((idx % base_len if ambiguous else idx, width, endianness, ambiguous))
                start = idx + 1
    return matches


def classify(returncode, stdout, stderr):
    """Returns (is_crash, description)."""
    text = (stdout + stderr).decode("latin-1", errors="replace")
    asan = ASAN_RE.search(text)
    if asan:
        sanitizer, kind, addr = asan.groups()
        desc = f"{sanitizer}: {kind}" + (f" at {addr}" if addr else "")
        return True, desc

    if os.name == "posix":
        if returncode < 0:
            sig = -returncode
            name = SIGNAL_NAMES.get(sig, f"signal {sig}")
            return True, f"Killed by {name} ({sig})"
        return False, f"Exit code {returncode}"

    uval = returncode & 0xFFFFFFFF
    if uval in WINDOWS_EXCEPTIONS:
        return True, f"{WINDOWS_EXCEPTIONS[uval]} (0x{uval:08X})"
    if uval >= 0xC0000000:
        return True, f"Unknown NTSTATUS exception (0x{uval:08X})"
    return False, f"Exit code {returncode}"


def gdb_crash_report(target_cmd, mode, payload, timeout):
    """Re-run the crashing input under gdb to recover a faulting address.
    A plain SIGSEGV from an uninstrumented binary (no ASan) prints nothing
    useful on its own, so this is the only way to locate the offset without
    manual reverse engineering. Best-effort: any gdb failure is swallowed."""
    gdb_path = shutil.which("gdb") if sys.platform.startswith("linux") else None
    if not gdb_path:
        return None
    cmd = [gdb_path, "-q", "-batch", "-ex", "set pagination off",
           "-ex", "run", "-ex", "bt", "--args"] + target_cmd
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if mode == "stdin" else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        stdout, stderr = proc.communicate(
            input=payload if mode == "stdin" else None, timeout=timeout + 5)
        return (stdout + stderr).decode("latin-1", "replace")
    except Exception:
        return None


def extract_gdb_fault_addresses(gdb_text):
    """Pulls only the faulting PC out of a gdb transcript: the signal report
    line and backtrace frame #0. Frames #1+ and `info registers` are
    deliberately not scanned — once the stack is corrupted, gdb's unwinder
    keeps walking through adjacent stack words that are just more payload
    bytes, producing a flood of bogus "addresses" that aren't actually the
    value controlling execution."""
    addrs = set()
    m = GDB_SIGNAL_RE.search(gdb_text)
    if m:
        addrs.add(int(m.group(1), 16))
    m0 = GDB_FRAME0_RE.search(gdb_text)
    if m0:
        addrs.add(int(m0.group(1), 16))
    return addrs


def posix_resource_limiter(memory_mb, cpu_seconds):
    def limiter():
        import resource

        if memory_mb:
            mem_bytes = memory_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        if cpu_seconds:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    return limiter


def validate_target(path):
    if not os.path.isfile(path):
        raise FuzzerError(f"Target not found: {path}")
    if os.name == "posix" and not os.access(path, os.X_OK):
        raise FuzzerError(f"Target is not executable: {path}")


class BinaryFuzzer:
    def __init__(self, target, extra_args, mode, timeout, memory_limit,
                 cpu_limit, use_limits, output_dir, use_gdb=False, verbose=False):
        self.target = target
        self.extra_args = extra_args
        self.mode = mode
        self.timeout = timeout
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.use_limits = use_limits
        self.output_dir = output_dir
        self.use_gdb = use_gdb
        self.verbose = verbose
        self.executions = 0

    def build_command(self, payload, file_path=None):
        if self.mode == "stdin":
            args = list(self.extra_args)
        elif self.mode == "argv":
            value = payload if os.name == "posix" else payload.decode("latin-1")
            if PLACEHOLDER in self.extra_args:
                args = [value if a == PLACEHOLDER else a for a in self.extra_args]
            else:
                args = list(self.extra_args) + [value]
        elif self.mode == "file":
            if PLACEHOLDER in self.extra_args:
                args = [file_path if a == PLACEHOLDER else a for a in self.extra_args]
            else:
                args = list(self.extra_args) + [file_path]
        else:
            raise FuzzerError(f"Unknown mode: {self.mode}")
        return [self.target] + args

    def run_once(self, length):
        """Run the target once against a cyclic pattern of the given length.
        Returns a dict describing the outcome."""
        payload = generate_pattern(length)
        tmp_path = None
        if self.mode == "file":
            fd, tmp_path = tempfile.mkstemp(prefix="fuzz_", dir=self.output_dir)
            with os.fdopen(fd, "wb") as f:
                f.write(payload)

        cmd = self.build_command(payload, file_path=tmp_path)
        stdin_data = payload if self.mode == "stdin" else None

        preexec = None
        if os.name == "posix" and self.use_limits:
            preexec = posix_resource_limiter(self.memory_limit, self.cpu_limit)

        self.executions += 1
        result = {
            "length": length,
            "command": [c if isinstance(c, str) else c.decode("latin-1", "replace") for c in cmd],
            "mode": self.mode,
            "timed_out": False,
            "returncode": None,
            "is_crash": False,
            "description": "",
            "offsets": [],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                preexec_fn=preexec,
            )
        except FileNotFoundError:
            if tmp_path:
                os.unlink(tmp_path)
            raise FuzzerError(f"Binary not found or not executable: {self.target}")

        try:
            stdout, stderr = proc.communicate(input=stdin_data, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            result["timed_out"] = True
            if tmp_path:
                os.unlink(tmp_path)
            return result, payload

        result["returncode"] = proc.returncode
        is_crash, desc = classify(proc.returncode, stdout, stderr)
        result["is_crash"] = is_crash
        result["description"] = desc
        result["stderr_excerpt"] = stderr.decode("latin-1", "replace")[:2000]

        if is_crash:
            addrs = {int(m, 16) for m in HEX_ADDR_RE.findall(
                (stdout + stderr).decode("latin-1", "replace"))}

            if not addrs and self.use_gdb:
                gdb_text = gdb_crash_report(cmd, self.mode, payload, self.timeout)
                if gdb_text:
                    addrs = extract_gdb_fault_addresses(gdb_text)
                    result["gdb_excerpt"] = gdb_text[-2000:]

            offsets = []
            for addr in addrs:
                for off, width, endianness, ambiguous in find_offsets(payload, addr):
                    offsets.append({
                        "address": hex(addr),
                        "offset": off,
                        "width": width,
                        "endianness": endianness,
                        "ambiguous": ambiguous,
                    })
            result["offsets"] = offsets

        if tmp_path:
            if is_crash and self.output_dir:
                keep_path = os.path.join(self.output_dir, f"crash_{length}.bin")
                os.replace(tmp_path, keep_path)
            else:
                os.unlink(tmp_path)

        return result, payload

    def save_crash_payload(self, length, payload):
        if not self.output_dir:
            return None
        path = os.path.join(self.output_dir, f"crash_{length}.bin")
        with open(path, "wb") as f:
            f.write(payload)
        return path


def linear_search(fuzzer, min_length, max_length, step, stop_on_first, progress=True):
    results = []
    lengths = list(range(min_length, max_length + 1, step)) or [max_length]
    total = len(lengths)
    for i, length in enumerate(lengths, 1):
        if progress:
            pct = (i / total) * 100
            sys.stdout.write(f"\r[*] Testing {length} bytes ({i}/{total} - {pct:.1f}%)")
            sys.stdout.flush()
        try:
            result, payload = fuzzer.run_once(length)
        except KeyboardInterrupt:
            if progress:
                print(f"\n[!] Interrupted at {length} bytes, keeping {len(results)} result(s)")
            break
        if result["timed_out"]:
            if progress:
                print(f"\n[!] Timeout at {length} bytes")
            continue
        results.append(result)
        if result["is_crash"]:
            if progress:
                print(f"\n[!] Crash detected with {length} bytes: {result['description']}")
                for off in result["offsets"]:
                    tag = " (ambiguous, pattern repeated)" if off["ambiguous"] else ""
                    print(f"    Offset: {off['offset']} bytes "
                          f"(addr {off['address']}, {off['width']*8}-bit {off['endianness']}-endian){tag}")
                if not result["offsets"]:
                    print("    No address found in output to compute an offset.")
            if fuzzer.mode != "file" and fuzzer.output_dir:
                fuzzer.save_crash_payload(length, payload)
            if stop_on_first:
                break
        time.sleep(0.05)
    if progress:
        print()
    return results


def binary_search(fuzzer, min_length, max_length, step, progress=True):
    """Finds the minimal crashing length assuming monotonic behaviour (once
    the target crashes at length L, it keeps crashing for every length > L).
    This does not hold for every bug class, so `linear` remains the default;
    this mode trades thoroughness for far fewer executions (O(log n))."""
    results = []

    top_result, top_payload = fuzzer.run_once(max_length)
    results.append(top_result)
    if top_result["timed_out"] or not top_result["is_crash"]:
        if progress:
            print(f"[*] No crash at max length ({max_length} bytes) — "
                  "raise --max-length or use --search linear for a full survey.")
        return results

    lo, hi = min_length, max_length
    crash_result, crash_payload = top_result, top_payload
    while hi - lo > step:
        mid = ((lo + hi) // 2 // step) * step
        if mid <= lo:
            break
        try:
            result, payload = fuzzer.run_once(mid)
        except KeyboardInterrupt:
            if progress:
                print(f"\n[!] Interrupted while probing {mid} bytes")
            break
        results.append(result)
        if progress:
            state = result["description"] if not result["timed_out"] else "timeout"
            print(f"[*] Probing {mid} bytes -> {state}")
        if result["is_crash"]:
            hi = mid
            crash_result, crash_payload = result, payload
        else:
            lo = mid

    print(f"\n[!] Minimal crash length found: {crash_result['length']} bytes "
          f"({crash_result['description']})")
    for off in crash_result["offsets"]:
        tag = " (ambiguous, pattern repeated)" if off["ambiguous"] else ""
        print(f"    Offset: {off['offset']} bytes "
              f"(addr {off['address']}, {off['width']*8}-bit {off['endianness']}-endian){tag}")
    if fuzzer.mode != "file" and fuzzer.output_dir:
        fuzzer.save_crash_payload(crash_result["length"], crash_payload)
    return results


def write_report(output_dir, target, mode, search, results, executions, elapsed):
    if not output_dir:
        return
    report = {
        "target": target,
        "mode": mode,
        "search": search,
        "platform": sys.platform,
        "executions": executions,
        "elapsed_seconds": round(elapsed, 2),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "results": results,
    }
    path = os.path.join(output_dir, "report.json")
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[*] Report written to {path}")


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Fuzz a Windows or Linux binary for stack buffer overflows "
                     "via stdin, argv or a file, and locate the crash offset.")
    parser.add_argument("target", help="path to the target binary")
    parser.add_argument("--args", default="",
                         help=f"extra arguments passed to the target (shell-quoted). "
                              f"Use {PLACEHOLDER} as the payload/file placeholder.")
    parser.add_argument("--mode", choices=["stdin", "argv", "file"], default="stdin",
                         help="where the fuzz payload is delivered (default: stdin)")
    parser.add_argument("--min-length", type=int, default=100)
    parser.add_argument("--max-length", type=int, default=5000)
    parser.add_argument("--step", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=5.0, help="seconds per run")
    parser.add_argument("--search", choices=["linear", "binary"], default="linear",
                         help="linear: test every length, thorough. "
                              "binary: O(log n) runs, assumes monotonic crashes.")
    parser.add_argument("--continue-after-crash", action="store_true",
                         help="linear mode only: keep going after the first crash")
    parser.add_argument("--output-dir", default=None,
                         help="directory to save crash payloads and a JSON report")
    parser.add_argument("--memory-limit", type=int, default=0,
                         help="MB, POSIX only, 0 to disable (default: 0/disabled). "
                              "Leave disabled for AddressSanitizer/UBSan/MSan targets: "
                              "they reserve huge virtual address ranges for shadow "
                              "memory and a low RLIMIT_AS makes them abort on startup, "
                              "producing false-positive crashes on every run.")
    parser.add_argument("--cpu-limit", type=int, default=10,
                         help="seconds, POSIX only, 0 to disable (default: 10)")
    parser.add_argument("--no-limits", action="store_true",
                         help="disable POSIX resource limits entirely")
    parser.add_argument("--gdb", action="store_true",
                         help="Linux only: on a crash with no address in the target's "
                              "own output, re-run it once under gdb to recover the "
                              "faulting address (needed for plain SIGSEGV crashes on "
                              "binaries with no sanitizer instrumentation)")
    parser.add_argument("-q", "--quiet", action="store_true")
    return parser.parse_args(argv)


def main():
    args = parse_args(sys.argv[1:])

    if args.min_length < 0 or args.max_length <= 0 or args.step <= 0:
        print("[!] --min-length must be >= 0 and --max-length/--step must be > 0", file=sys.stderr)
        sys.exit(2)
    if args.min_length >= args.max_length:
        print("[!] --min-length must be smaller than --max-length", file=sys.stderr)
        sys.exit(2)
    if args.mode == "file" and PLACEHOLDER not in args.args:
        print(f"[*] --mode file: no {PLACEHOLDER} placeholder in --args, "
              "the temp file path will be appended as the last argument.")

    try:
        validate_target(args.target)
    except FuzzerError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)

    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)

    extra_args = shlex.split(args.args)

    fuzzer = BinaryFuzzer(
        target=args.target,
        extra_args=extra_args,
        mode=args.mode,
        timeout=args.timeout,
        memory_limit=args.memory_limit,
        cpu_limit=args.cpu_limit,
        use_limits=not args.no_limits,
        output_dir=args.output_dir,
        use_gdb=args.gdb,
        verbose=not args.quiet,
    )

    print(f"[*] Target: {args.target}  mode={args.mode}  search={args.search}  "
          f"platform={sys.platform}")
    print(f"[*] Range: {args.min_length}-{args.max_length} bytes, step={args.step}, "
          f"timeout={args.timeout}s")

    start = time.time()
    try:
        if args.search == "linear":
            results = linear_search(
                fuzzer, args.min_length, args.max_length, args.step,
                stop_on_first=not args.continue_after_crash, progress=not args.quiet)
        else:
            results = binary_search(
                fuzzer, args.min_length, args.max_length, args.step, progress=not args.quiet)
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user, writing partial report...")
        results = []
    except FuzzerError as e:
        print(f"\n[!] {e}", file=sys.stderr)
        sys.exit(1)

    elapsed = time.time() - start
    crashes = [r for r in results if r["is_crash"]]

    print("\n" + "=" * 60)
    print("[*] Fuzzing completed.")
    print(f"    Executions: {fuzzer.executions}")
    print(f"    Elapsed: {elapsed:.1f}s")
    print(f"    Crashes detected: {len(crashes)}")
    if crashes:
        first = min(crashes, key=lambda r: r["length"])
        print(f"    Smallest crashing length: {first['length']} bytes ({first['description']})")
    print("=" * 60)

    write_report(args.output_dir, args.target, args.mode, args.search,
                 results, fuzzer.executions, elapsed)

    sys.exit(1 if crashes else 0)


if __name__ == "__main__":
    main()
