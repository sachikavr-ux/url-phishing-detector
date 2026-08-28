#!/usr/bin/env python3
"""
Package the Chrome extension into a zip file for easy distribution.

Usage:
    python package_extension.py

Creates: url-phishing-detector-extension.zip
"""

import os
import zipfile

EXTENSION_DIR = "extension"
OUTPUT_FILE = "url-phishing-detector-extension.zip"

INCLUDE_EXTENSIONS = {
    ".json", ".js", ".css", ".html", ".png", ".svg", ".ico",
}

EXCLUDE_FILES = {
    "Thumbs.db", ".DS_Store",
}


def main():
    if not os.path.isdir(EXTENSION_DIR):
        print(f"Error: '{EXTENSION_DIR}' directory not found.")
        print("Run this script from the project root.")
        return

    with zipfile.ZipFile(OUTPUT_FILE, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(EXTENSION_DIR):
            # Skip hidden directories
            dirs[:] = [d for d in dirs if not d.startswith(".")]

            for filename in sorted(files):
                if filename in EXCLUDE_FILES:
                    continue

                ext = os.path.splitext(filename)[1].lower()
                if ext not in INCLUDE_EXTENSIONS:
                    continue

                filepath = os.path.join(root, filename)
                arcname = os.path.relpath(filepath, ".")
                zf.write(filepath, arcname)
                print(f"  Added: {arcname}")

    size_kb = os.path.getsize(OUTPUT_FILE) / 1024
    print(f"\nCreated {OUTPUT_FILE} ({size_kb:.1f} KB)")
    print("Upload this file to the Chrome Web Store or share directly.")


if __name__ == "__main__":
    main()
