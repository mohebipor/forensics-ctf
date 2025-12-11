#!/usr/bin/env python3
import os
import sys
import re
import json
import subprocess
import shutil
import magic
from pathlib import Path

# ================= Settings =================
MAX_RECURSION_DEPTH = 2
PROCESSED_FILES = set()
JSON_OUTPUT = False
QUIET = False

# ================= Improved Color Theme =================
class C:
    if not QUIET:
        BOLD = "\033[1m"
        END = "\033[0m"

        OK = "\033[38;5;82m"        # neon green
        WARN = "\033[38;5;214m"     # orange
        ERR = "\033[38;5;196m"      # bright red
        INFO = "\033[38;5;39m"      # cyber blue
        DEBUG = "\033[38;5;244m"    # gray
    else:
        OK = WARN = ERR = INFO = DEBUG = BOLD = END = ""

# ================= Flag Patterns =================
FLAG_PATTERNS = [
    r'flag\{[^}]+\}',
    r'CTF\{[^}]+\}',
    r'picoCTF\{[^}]+\}',
    r'FLG\{[^}]+\}',
    r'FLAG[:=][\'"]?[^\'"\n\r]+',
]

RESULTS = {
    "target": "",
    "flags_found": [],
    "suggestions": [],
    "extracted_dirs": [],
    "errors": []
}

# ================= Logging =================
def log(msg, color=C.INFO, to_json=None):
    if not QUIET:
        print(f"{color}[+]{C.END} {msg}")
    if JSON_OUTPUT and to_json:
        RESULTS.setdefault(to_json[0], []).append(to_json[1])

# ================= Utilities =================
def find_flag_in_text(text):
    for pattern in FLAG_PATTERNS:
        m = re.findall(pattern, text, re.IGNORECASE)
        if m:
            return m[0]
    return None

def run_cmd(cmd, cwd=None, silent=True, timeout=60):
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, cwd=cwd, timeout=timeout
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        log(f"Timeout running: {cmd}", C.WARN)
        return ""
    except Exception as e:
        log(f"Error executing command: {e}", C.ERR)
        return ""

# ================= Memory Dump =================
def analyze_memory_dump(filepath):
    log("Analyzing Memory Dump using volatility3...", C.INFO)

    if not shutil.which("volatility3"):
        log("volatility3 not found on system.", C.WARN)
        RESULTS["suggestions"].append("Install volatility3: pip install volatility3")
        return False

    strings_out = run_cmd(f"strings '{filepath}' | grep -i flag")
    flag = find_flag_in_text(strings_out)

    if flag:
        log(f"Flag found in memory dump: {flag}", C.OK)
        RESULTS["flags_found"].append(flag)
        return True

    RESULTS["suggestions"].append("Try volatility3 plugins manually.")
    return False

# ================= Disk Image =================
def analyze_disk_image(filepath):
    log("Analyzing Disk Image...", C.INFO)

    if not shutil.which("mmls") or not shutil.which("fls"):
        log("sleuthkit (mmls/fls) not installed.", C.WARN)
        RESULTS["suggestions"].append("sudo apt install sleuthkit")
        return False

    mmls_out = run_cmd(f"mmls '{filepath}'")
    if "Cannot determine partition" in mmls_out:
        fs_offset = 0
    else:
        lines = [l for l in mmls_out.splitlines() if l.strip() and l[0].isdigit()]
        fs_offset = int(lines[0].split()[2]) if lines else 0

    flag = find_flag_in_text(run_cmd(f"strings -n 8 '{filepath}' | grep -i flag"))
    if flag:
        log(f"Flag found in disk image: {flag}", C.OK)
        RESULTS["flags_found"].append(flag)
        return True

    return False

# ================= File Analyzer =================
def extract_and_scan(filepath, depth=0):
    if depth >= MAX_RECURSION_DEPTH:
        return False

    filepath = os.path.abspath(filepath)
    if filepath in PROCESSED_FILES:
        return False
    PROCESSED_FILES.add(filepath)

    if not os.path.isfile(filepath):
        log(f"File does not exist: {filepath}", C.ERR)
        return False

    RESULTS["target"] = filepath
    log(f"Analyzing: {os.path.basename(filepath)}", C.INFO)

    try:
        mime = magic.from_file(filepath, mime=True)
        file_desc = magic.from_file(filepath, mime=False)
    except Exception as e:
        log(f"magic error: {e}", C.ERR)
        return False

    # Memory dump detection
    if "data" in mime and os.path.getsize(filepath) > 50 * 1024 * 1024:
        return analyze_memory_dump(filepath)

    # Disk image detection
    if filepath.endswith(('.img', '.dd', '.raw', '.iso')):
        return analyze_disk_image(filepath)

    # Strings
    flag = find_flag_in_text(run_cmd(f"strings '{filepath}'"))
    if flag:
        log(f"Flag detected: {flag}", C.OK)
        RESULTS["flags_found"].append(flag)
        return True

    # Text files
    if "text" in mime:
        with open(filepath, errors="ignore") as f:
            flag = find_flag_in_text(f.read())
            if flag:
                log(f"Flag found in text: {flag}", C.OK)
                RESULTS["flags_found"].append(flag)
                return True

    # Images (EXIF + steghide)
    if mime.startswith("image/"):
        exif = run_cmd(f"exiftool '{filepath}'")
        flag = find_flag_in_text(exif)
        if flag:
            log(f"Flag in EXIF: {flag}", C.OK)
            RESULTS["flags_found"].append(flag)
            return True

        if shutil.which("steghide"):
            tmp = "/tmp/steg_output"
            run_cmd(f"steghide extract -sf '{filepath}' -p '' -f -xf '{tmp}'")
            if os.path.exists(tmp):
                with open(tmp, errors="ignore") as f:
                    flag = find_flag_in_text(f.read())
                os.remove(tmp)
                if flag:
                    log(f"Flag extracted with steghide: {flag}", C.OK)
                    RESULTS["flags_found"].append(flag)
                    return True

    # Default suggestions if nothing matched
    RESULTS["suggestions"].extend([
        "strings file | grep -i flag",
        "binwalk -e file",
        "exiftool file",
        "steghide extract -sf file",
        "foremost -i file -o out/",
        "xxd file | less",
        "file file",
    ])

    return False

# ================= MAIN =================
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="CTF Forensics Helper (Enhanced Version)")
    parser.add_argument("file", help="File to analyze")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--quiet", "-q", action="store_true", help="Quiet mode")
    args = parser.parse_args()

    JSON_OUTPUT = args.json
    QUIET = args.quiet

    if QUIET:
        C.OK = C.WARN = C.ERR = C.INFO = C.BOLD = C.END = ""

    try:
        success = extract_and_scan(args.file)

        # JSON mode
        if JSON_OUTPUT:
            print(json.dumps(RESULTS, indent=2))
            sys.exit(0)

        # ================= PRINT RESULTS =================
        if RESULTS["flags_found"]:
            print()
            print(f"{C.OK}{C.BOLD}Flags Found:{C.END}")
            for f in RESULTS["flags_found"]:
                print(f"  → {f}")
            print()
        else:
            print()
            print(f"{C.ERR}{C.BOLD}No flags found.{C.END}\n")

            print(f"{C.WARN}{C.BOLD}Possible next steps:{C.END}")
            unique_suggestions = list(dict.fromkeys(RESULTS["suggestions"]))
            for s in unique_suggestions:
                print(f"  - {s}")
            print()

    except KeyboardInterrupt:
        log("Interrupted by user.", C.WARN)


        
