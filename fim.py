#!/usr/bin/env python3
"""
fim.py — Monitor de integridad de archivos (File Integrity Monitor).

Crea una línea base (baseline) con hashes SHA-256 de los archivos de un
directorio y luego detecta archivos modificados, nuevos o eliminados.
Es la misma idea que usan herramientas como Tripwire, AIDE u OSSEC.

Uso:
    python3 fim.py init   ./carpeta           # crea baseline.json
    python3 fim.py check  ./carpeta           # compara contra baseline.json
    python3 fim.py check  ./carpeta --baseline otro.json
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime

DEFAULT_BASELINE = "baseline.json"


def sha256_file(path: str, chunk: int = 65536) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


def scan_directory(root: str, ignore: set) -> dict:
    """Devuelve {ruta_relativa: {sha256, size, mtime}} para cada archivo."""
    result = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ignore]
        for name in filenames:
            if name in ignore:
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            try:
                st = os.stat(full)
                result[rel] = {
                    "sha256": sha256_file(full),
                    "size": st.st_size,
                    "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                }
            except (PermissionError, FileNotFoundError):
                print(f"[!] No se pudo leer: {rel}", file=sys.stderr)
    return result


def cmd_init(args):
    ignore = set(args.ignore) | {os.path.basename(args.baseline)}
    data = scan_directory(args.directory, ignore)
    with open(args.baseline, "w") as f:
        json.dump({"created": datetime.now().isoformat(timespec="seconds"),
                   "root": os.path.abspath(args.directory),
                   "files": data}, f, indent=2)
    print(f"Baseline creada: {len(data)} archivo(s) registrados en {args.baseline}")


def cmd_check(args):
    if not os.path.exists(args.baseline):
        print(f"[!] No existe {args.baseline}. Ejecuta primero: fim.py init {args.directory}")
        return 2

    with open(args.baseline) as f:
        baseline = json.load(f)["files"]

    ignore = set(args.ignore) | {os.path.basename(args.baseline)}
    current = scan_directory(args.directory, ignore)

    modified = [p for p in baseline if p in current and baseline[p]["sha256"] != current[p]["sha256"]]
    deleted = [p for p in baseline if p not in current]
    added = [p for p in current if p not in baseline]

    print(f"Archivos en baseline: {len(baseline)} | actuales: {len(current)}\n")
    for p in sorted(modified):
        print(f"[MODIFICADO] {p}")
    for p in sorted(deleted):
        print(f"[ELIMINADO]  {p}")
    for p in sorted(added):
        print(f"[NUEVO]      {p}")

    if not (modified or deleted or added):
        print("Integridad OK: no se detectaron cambios.")
        return 0

    print(f"\nResumen: {len(modified)} modificado(s), {len(deleted)} eliminado(s), {len(added)} nuevo(s)")
    return 1


def main():
    parser = argparse.ArgumentParser(description="Monitor de integridad de archivos (SHA-256).")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "check"):
        p = sub.add_parser(name)
        p.add_argument("directory")
        p.add_argument("--baseline", default=DEFAULT_BASELINE)
        p.add_argument("--ignore", nargs="*", default=[".git", "__pycache__"])

    args = parser.parse_args()
    if not os.path.isdir(args.directory):
        print(f"[!] No es un directorio: {args.directory}")
        sys.exit(2)

    if args.command == "init":
        cmd_init(args)
    else:
        sys.exit(cmd_check(args))


if __name__ == "__main__":
    main()
