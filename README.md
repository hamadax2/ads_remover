Regex APK Patcher

A lightweight Python tool for patching Android APKs by applying regex-based search-and-replace operations to Smali code.

Unlike traditional SSL patchers that rely on hardcoded patterns, this tool loads patch definitions from a "regex.txt" file, allowing you to create reusable patches for many different applications.

Features

- Apply unlimited regex patches from a text file
- Supports multi-dex APKs ("smali", "smali_classes2", "smali_classes3", etc.)
- Works with APKs decompiled using Apktool
- Smali-only patching (resources are not modified)
- Supports regex capture groups ("$1", "$2", ...)
- Compatible with Termux and Linux environments
- Easy to extend with custom patch rules

Requirements

Linux / Termux

pkg install python
pkg install apktool
pkg install aapt2

Python

Python 3.10+ recommended.

Required packages:

pip install defusedxml

Installation

Clone the repository:

git clone https://github.com/yourusername/regex-apk-patcher.git
cd regex-apk-patcher

Usage

Basic Usage

python regex_patch.py app.apk

Custom Regex File

python regex_patch.py app.apk --regex-file my_patches.txt

Regex File Format

Create a file named "regex.txt".

Example:

# Example patch

search:
const/4 v0, 0x0

replace:
const/4 v0, 0x1

Capture groups are supported:

search:
invoke-virtual \{(.*?)\}, Ljava/lang/String;->length\(\)I

replace:
const/4 v0, 0x1

Backreferences:

search:
(.+)

replace:
$1

How It Works

1. Decompile APK using Apktool.
2. Locate all Smali directories.
3. Apply regex patches to every ".smali" file.
4. Rebuild the APK.
5. Output a patched APK.

Resources are not decoded ("apktool d -r"), which improves compatibility with protected applications and avoids resource compilation issues.

Output

Patched APKs are saved as:

original.apk_regex_patched.apk

Example

python regex_patch.py MavenX.apk

Output:

Decompiling APK...
Modifying APK...
Loaded 18 regex pair(s)
Applying regex patches...
Recompiling APK...
APK patched successfully!

Disclaimer

This project is intended for educational purposes, reverse engineering research, interoperability testing, and authorized application modification.

Ensure that you have the legal right to modify any APK before using this tool.

License

MIT License# ads_remover
