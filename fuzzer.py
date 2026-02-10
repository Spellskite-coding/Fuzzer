import subprocess
import sys
import time
import re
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

def fuzz(target_path, max_length=5000, step=100, timeout=5, stop_after_first_crash=True):
    total_iterations = max_length // step
    crash_count = 0
    offset = -1
    crash_length = -1

    print(f"[*] Starting fuzzing of {target_path} (max {max_length} bytes, step {step})")
    for i, length in enumerate(range(step, max_length + 1, step), 1):
        input_data = generate_cyclic_pattern(length)
        percent = (i / total_iterations) * 100
        # Affichage de la barre de progression
        sys.stdout.write(f"\r[*] Testing {length} bytes ({i}/{total_iterations} - {percent:.1f}%)")
        sys.stdout.flush()

        try:
            proc = subprocess.Popen(
                target_path,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=True
            )
            try:
                stdout, stderr = proc.communicate(input=input_data, timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                print("\nTimeout!")
                continue

            if proc.returncode != 0:
                print(f"\n[!] Crash detected with {length} bytes!")
                print(f"    Return code: {proc.returncode} (0x{proc.returncode:08x})")
                error_msg = stderr.decode('latin-1', errors='replace')
                print(f"    Error: {error_msg}")
                crash_count += 1
                crash_length = length

                # Détection des adresses de crash
                match = re.search(r'0x([0-9a-fA-F]+)', error_msg)
                if match:
                    crashed_value = int(match.group(1), 16)
                    offset = find_offset(input_data, crashed_value)
                    if offset >= 0:
                        print(f"[+] Offset found: {offset} bytes")
                    else:
                        print("[-] Could not find offset with this address.")
                else:
                    print("[-] No crash address found in error output.")
                    if proc.returncode == 3221225781:  # STATUS_STACK_BUFFER_OVERRUN
                        print("[!] Stack buffer overflow detected (Windows exception 0xC0000409)!")

                if stop_after_first_crash:
                    break
            else:
                print("\nOK")

        except FileNotFoundError:
            print(f"\n[!] Binary not found: {target_path}")
            sys.exit(1)
        except Exception as e:
            print(f"\n[!] Unexpected error: {e}")
            break

        time.sleep(0.1)

    # Résumé final
    print("\n" + "="*50)
    print("[*] Fuzzing completed.")
    print(f"    Max length tested: {max_length} bytes")
    print(f"    Crashes detected: {crash_count}")
    if crash_length > 0:
        print(f"    Last crash at: {crash_length} bytes")
    if offset >= 0:
        print(f"    Offset found: {offset} bytes")
    else:
        print("    Offset: None")
    print("="*50)

    return crash_length

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python fuzzer.py <path_to_binary>")
        sys.exit(1)
    target = sys.argv[1]
    crash_length = fuzz(target)
    if crash_length > 0:
        print(f"\n[!] Binary crashed with {crash_length} bytes.")
    else:
        print("\n[*] No crash detected.")
