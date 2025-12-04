import subprocess
import sys
import time
from struct import pack

def generate_cyclic_pattern(length):
    pattern = b""
    for i in range(length // 4):
        pattern += pack("<I", i)
    return pattern

def find_offset(pattern, crashed_value):
    try:
        return pattern.find(pack("<I", crashed_value))
    except:
        return -1

def fuzz(target_path, max_length=5000, step=100):
    for length in range(1, max_length + 1, step):
        input_data = generate_cyclic_pattern(length)
        print(f"[*] Testing with {length} bytes (cyclic pattern)...")
        try:
            proc = subprocess.Popen(
                target_path,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            stdout, stderr = proc.communicate(input=input_data)
            if proc.returncode != 0:
                print(f"[!] Crash detected with {length} bytes!")
                print(f"    Return code: {proc.returncode}")
                print(f"    Error: {stderr.decode('latin-1')}")
                import re
                match = re.search(r'0x([0-9a-fA-F]+)', stderr.decode('latin-1'))
                if match:
                    crashed_value = int(match.group(1), 16)
                    offset = find_offset(input_data, crashed_value)
                    if offset >= 0:
                        print(f"[+] Offset found: {offset} bytes")
                    else:
                        print("[-] Could not find offset with this address.")
                else:
                    print("[-] No crash address found in error output.")
                return length
        except Exception as e:
            print(f"[!] Unexpected error: {e}")
            return length
        time.sleep(0.1)
    print("[*] No crash detected up to maximum length.")
    return -1

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python fuzzer.py <path_to_binary>")
        sys.exit(1)
    target = sys.argv[1]
    print(f"[*] Starting fuzzing of {target}...")
    crash_length = fuzz(target)
    if crash_length > 0:
        print(f"[!] Binary crashed with {crash_length} bytes.")
    else:
        print("[*] No crash detected.")
