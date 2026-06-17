# -*- coding: utf-8 -*-
# @author: based on ssl_patch.py by AbhiTheModder
#
# regex_patch.py
# Like ssl_patch.py, but instead of hardcoded OkHttp3 / javax regexes,
# reads all search->replace pairs from a regex.txt file and applies them
# to every .smali file in the decompiled APK tree.
#
# regex.txt format (same as MT Manager / similar tools):
#
#   # optional comment
#
#   search:
#   <regex pattern>
#   replace:
#   <replacement>   <- uses $1, $2 ... for back-references and \n / \t escapes
#
# Usage:
#   python regex_patch.py app.apk
#   python regex_patch.py app.apk --regex-file my_patches.txt
#   python regex_patch.py app.apks --regex-file my_patches.txt

import argparse
import os
import re
import subprocess
import tempfile
from zipfile import BadZipFile, ZipFile

RED    = "\033[0;31m"
GREEN  = "\033[0;32m"
YELLOW = "\033[0;33m"
BLUE   = "\033[0;34m"
NC     = "\033[0m"

APKTOOL = "apktool"  # Replace with your APKEditor path :)
REGEX_FILE_PATH = "regex.txt"     # Default regex pairs file

XML_CONTENT = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system"/>
            <certificates overridePins="true" src="user"/>
        </trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="system"/>
            <certificates overridePins="true" src="user"/>
        </trust-anchors>
    </debug-overrides>
</network-security-config>"""


# ---------------------------------------------------------------------------
# regex.txt parser
# ---------------------------------------------------------------------------

def _convert_replace_pattern(pattern: str) -> str:
    """
    Convert a regex.txt replacement pattern to Python re.sub format.

    regex.txt uses:
      $0          -> entire match     -> Python: \\g<0>
      $1, $2 ...  -> back-reference N -> Python: \\1, \\2 ...
      \\n, \\t     -> re.sub handles these automatically
    """
    # $0 -> \\g<0>  (\\0 in Python is the null byte, so use the named form)
    result = re.sub(r'\$0(?=\D|$)', r'\\g<0>', pattern)
    # $N (N >= 1) -> \\N
    result = re.sub(r'\$(\d+)', r'\\\1', result)
    return result


def parse_regex_file(regex_file: str) -> list[tuple[str, str]]:
    """
    Parse a regex.txt file and return a list of (search_pattern, replace_pattern) tuples.

    Format::

        search:
        <pattern line>
        replace:
        <replacement line>

    Lines starting with '#' and blank lines are ignored at the block level.
    Each search/replace pattern occupies exactly one (possibly very long) line.
    Multiple pairs are separated by blank lines; section headers (e.g. #remove ads)
    are also supported.
    """
    pairs: list[tuple[str, str]] = []

    with open(regex_file, "r", encoding="utf-8") as fh:
        content = fh.read()

    # Normalise Windows / old-Mac line endings
    content = content.replace("\r\n", "\n").replace("\r", "\n")
    lines = content.split("\n")

    i = 0
    while i < len(lines):
        stripped = lines[i].strip()

        # Skip blank lines and comment lines
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        if stripped == "search:":
            i += 1

            # Skip blank lines between "search:" and the actual pattern
            while i < len(lines) and not lines[i].strip():
                i += 1

            if i >= len(lines):
                break

            # One (long) line = one search pattern
            search_pattern = lines[i].strip()
            i += 1

            # Advance past anything until we find "replace:"
            while i < len(lines) and lines[i].strip() != "replace:":
                i += 1

            if i >= len(lines):
                break  # malformed -- no matching replace:

            # Skip the "replace:" line itself
            i += 1

            # Skip blank lines between "replace:" and the replacement
            while i < len(lines) and not lines[i].strip():
                i += 1

            if i >= len(lines):
                break

            # One (long) line = one replace pattern
            replace_pattern = lines[i].strip()
            i += 1

            # Convert $N references for Python re.sub
            replace_pattern = _convert_replace_pattern(replace_pattern)

            if search_pattern:
                pairs.append((search_pattern, replace_pattern))

        else:
            i += 1

    return pairs


# ---------------------------------------------------------------------------
# Smali regex patching
# ---------------------------------------------------------------------------

def apply_regex(root_directory: str, search_pattern: str, replace_pattern: str) -> None:
    """Apply one regex search->replace pair to every .smali file under root_directory."""
    try:
        # MULTILINE so that $ / ^ match line boundaries inside smali files
        pattern = re.compile(search_pattern, re.MULTILINE)
    except re.error as exc:
        preview = search_pattern[:120] + ("..." if len(search_pattern) > 120 else "")
        print(f"{YELLOW}WARNING: Skipping invalid regex -- {exc}{NC}")
        print(f"  Pattern: {preview}")
        return

    for dirpath, _, filenames in os.walk(root_directory):
        for filename in filenames:
            if not filename.endswith(".smali"):
                continue

            file_path = os.path.join(dirpath, filename)
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as fh:
                    original = fh.read()

                patched = pattern.sub(replace_pattern, original)

                if patched != original:
                    with open(file_path, "w", encoding="utf-8") as fh:
                        fh.write(patched)
                    print(f"INFO: Patched -> {file_path}")

            except Exception as exc:
                print(f"{YELLOW}WARNING: Could not process {file_path}: {exc}{NC}")


def apply_regex_patches(smali_dir: str, regex_file: str) -> None:
    """Load all pairs from *regex_file* and apply them to *smali_dir*."""
    if not os.path.exists(regex_file):
        print(f"{RED}ERROR: Regex file not found: {regex_file}{NC}")
        return

    pairs = parse_regex_file(regex_file)
    if not pairs:
        print(f"{YELLOW}WARNING: No valid regex pairs found in {regex_file}{NC}")
        return

    print(f"{GREEN}INFO: Loaded {len(pairs)} regex pair(s) from {regex_file}{NC}")
    print(f"INFO: Applying regex patches to {smali_dir}")

    for idx, (search_pat, replace_pat) in enumerate(pairs, start=1):
        print(f"INFO: Patch {idx}/{len(pairs)} ...")
        apply_regex(smali_dir, search_pat, replace_pat)


# ---------------------------------------------------------------------------
# APK build pipeline  (same as ssl_patch.py; decompile always omits -dex
# so that smali files are produced for patching)
# ---------------------------------------------------------------------------

def merge_apks(file_path: str) -> str | None:
    return file_path
    file_name = os.path.basename(file_path)
    out_path = os.path.join(
        os.path.dirname(file_path), file_name.rsplit(".", maxsplit=1)[0] + ".apk"
    )
    cmdr = ["java", "-jar", APKEDITOR_PATH, "m", "-i", file_path, "-o", out_path]
    try:
        subprocess.run(cmdr, check=True)
        return out_path
    except subprocess.CalledProcessError:
        print(f"{RED}ERROR: Failed to merge apk{NC}")
        return None


def decompile_apk(temp_dir: str, file_path: str) -> None:
    cmdr = [
        "apktool",
        "d",
        "-r",  # don't decode resources
        file_path,
        "-o",
        f"{temp_dir}/out",
        "-f",
    ]

    try:
        subprocess.run(cmdr, check=True)
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: {exc}")
        exit(1)


def recompile_apk(temp_dir: str, file_name: str) -> None:
    cmdr = [
        "apktool",
        "b",
        f"{temp_dir}/out",
        "--aapt",
        "/data/data/com.termux/files/usr/bin/aapt2",
        "-o",
        file_name,
    ]

    try:
        subprocess.run(cmdr, check=True)
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: {exc}")
        exit(1)

# ---------------------------------------------------------------------------
# Main patch flow
# ---------------------------------------------------------------------------

def modify_apk(temp_dir: str, regex_file: str) -> None:
    try:
        out_dir = f"{temp_dir}/out"

        smali_dirs = []

        for item in os.listdir(out_dir):
            full_path = os.path.join(out_dir, item)

            if os.path.isdir(full_path) and item.startswith("smali"):
                smali_dirs.append(full_path)

        if not smali_dirs:
            raise RuntimeError("No smali directories found")

        for smali_dir in smali_dirs:
            print(f"{GREEN}Patching {smali_dir}{NC}")
            apply_regex_patches(smali_dir, regex_file)

        print(f"{GREEN}Smali patching completed{NC}")

    except Exception as exc:
        raise RuntimeError(f"Error modifying APK: {exc}") from exc

def patch_apk(apk_path: str, regex_file: str) -> None:
    file_name = os.path.basename(apk_path) + "_regex_patched.apk"

    with tempfile.TemporaryDirectory() as temp_dir:
        print(f"{GREEN}Decompiling APK...{NC}")
        decompile_apk(temp_dir, apk_path)

        if not os.path.exists(f"{temp_dir}/out"):
            print(f"{RED}ERROR: {NC}Failed to decompile APK.")
            exit(1)

        print(f"{GREEN}Modifying APK...{NC}")
        modify_apk(temp_dir, regex_file)

        print(f"{GREEN}Recompiling APK...{NC}")
        recompile_apk(temp_dir, file_name)

        if os.path.exists(file_name):
            print(f"{GREEN}APK patched successfully!{NC}")
            print(f"{GREEN}Patched APK saved as {file_name}{NC}")
        else:
            print(f"{RED}ERROR: {NC}Failed to recompile APK.")
            exit(1)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Patch an APK/APKS file by applying regex search->replace pairs "
            "from a regex.txt file to all smali files, plus network-security "
            "config patching (identical to ssl_patch.py)."
        )
    )
    parser.add_argument("apk_path", help="Path to the APK or APKS file to patch")
    parser.add_argument(
        "--regex-file",
        help=f"Path to the regex pairs file (default: {REGEX_FILE_PATH})",
        default=REGEX_FILE_PATH,
    )
    args = parser.parse_args()

    apk_path: str = args.apk_path
    regex_file: str = args.regex_file

    
     

    if not os.path.exists(regex_file):
        print(f"{RED}ERROR: Regex file not found: {YELLOW}{regex_file}{NC}")
        exit(1)

    if apk_path.endswith(".apks"):
        try:
            with ZipFile(apk_path, "r") as zip_ref:
                zip_ref.testzip()
            print("Split APK detected. Merging...")
            apk_path = merge_apks(apk_path)
            if apk_path:
                print(f"Merged APK saved as {apk_path}")
            else:
                print(f"{RED}ERROR: {NC}Failed to merge APKS file.")
                exit(1)
        except BadZipFile:
            print(f"{RED}ERROR: {NC}Invalid APKS file: {apk_path}")
            exit(1)

    patch_apk(apk_path, regex_file)
