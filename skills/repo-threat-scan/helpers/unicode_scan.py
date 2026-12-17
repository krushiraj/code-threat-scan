#!/usr/bin/env python3
"""Trojan Source / hidden-character scanner (threat-catalog cat 4, cat 10b).

Scans text files for:
  - bidirectional control chars (U+202A-202E, U+2066-2069)  -> Trojan Source
  - zero-width chars (U+200B-200D, U+FEFF, U+2060)           -> hidden text
  - mixed-script / non-ASCII identifiers (heuristic homoglyph flag)

Read-only. Prints one finding per line: SEVERITY\tRULE\tfile:line\tdetail
Usage: unicode_scan.py <dir>
"""
import os, sys, unicodedata

BIDI = {0x202A,0x202B,0x202C,0x202D,0x202E,0x2066,0x2067,0x2068,0x2069}
ZW   = {0x200B,0x200C,0x200D,0x2060,0xFEFF}
SKIP_DIRS = {'.git','node_modules','.venv','venv'}
# Zero-width and non-Latin letters are routine in bundles and vendored libraries,
# so these dirs only get the bidi check.
OUTPUT_DIRS = {'dist','build','.next','vendor'}
TEXT_EXT = {'.js','.mjs','.cjs','.ts','.mts','.cts','.jsx','.tsx','.py','.go','.rs','.rb','.php','.java',
            '.c','.h','.cpp','.cs','.sh','.bash','.zsh','.ps1','.json','.md','.txt','.yml','.yaml',
            '.toml','.cfg','.ini','.html','.css','.vue','.svelte',''}

def looks_texty(path):
    _, ext = os.path.splitext(path)
    return ext.lower() in TEXT_EXT

def main(root):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        in_output = bool(OUTPUT_DIRS.intersection(os.path.relpath(dirpath, root).split(os.sep)))
        for fn in files:
            p = os.path.join(dirpath, fn)
            if not looks_texty(p):
                continue
            try:
                with open(p, 'r', encoding='utf-8') as f:
                    for lineno, line in enumerate(f, 1):
                        cps = {ord(c) for c in line}
                        if cps & BIDI:
                            print(f"CRITICAL\tTS-BIDI\t{p}:{lineno}\tbidirectional control character (Trojan Source, CVE-2021-42574)")
                        if in_output:
                            continue
                        if cps & ZW:
                            print(f"WARN\tTS-ZWSP\t{p}:{lineno}\tzero-width/invisible character")
                        # homoglyph heuristic: non-ASCII letters inside an
                        # otherwise-code line (identifiers), excluding comments/strings-only
                        for c in line:
                            if ord(c) > 0x7F and unicodedata.category(c).startswith('L'):
                                try:
                                    name = unicodedata.name(c)
                                except ValueError:
                                    name = '?'
                                if 'LATIN' not in name:
                                    print(f"WARN\tTS-HOMO\t{p}:{lineno}\tnon-Latin letter U+{ord(c):04X} ({name}) — possible homoglyph")
                                    break
            except (UnicodeDecodeError, OSError):
                continue

if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '.')
