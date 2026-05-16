#!/usr/bin/env python3
"""
ExifBlade - Malicious Metadata Generator & EXIF Forensics Tool

Main entry point for launching ExifBlade.
"""

import sys
from exifblade.cli import main

if __name__ == "__main__":
    # If no arguments provided, launch menu mode by default
    if len(sys.argv) == 1:
        sys.argv.append("--menu")

    main()
