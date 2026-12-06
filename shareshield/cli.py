"""Local privacy review with explicit cleaned-copy export."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .core import ShieldError, scan, export, write_report

def main(argv:list[str]|None=None)->int:
    ap=argparse.ArgumentParser(prog="shareshield",description=__doc__)
    ap.add_argument("--version",action="version",version=__version__)
    sub=ap.add_subparsers(dest="command",required=True)
    for cmd in ("scan","export"):
        p=sub.add_parser(cmd)
        p.add_argument("source",type=Path)
        if cmd=="scan": p.add_argument("--report",type=Path)
        else: p.add_argument("--destination",type=Path,required=True)
    sub.add_parser("gui",help="Open the desktop application")
    a=ap.parse_args(argv)
    try:
        if a.command=="gui":
            from .gui import main as gui
            gui()
            return 0
        r=scan(a.source)
        if a.command=="scan":
            if a.report: write_report(r,a.report)
            print(json.dumps(r.public(),indent=2,ensure_ascii=True))
            return 2 if not r.complete else 1 if any(f.findings or not f.eligible for f in r.files) else 0
        output,summary=export(r,a.destination)
        print(f"Created separate folder: {output.name}")
        print(json.dumps(summary,indent=2,ensure_ascii=True))
        return 1 if summary["excluded"] else 0
    except (ShieldError,OSError,ValueError) as exc:
        print("ShareShield: "+(str(exc) if isinstance(exc,ShieldError) else "File or I/O error"),file=sys.stderr)
        return 2
