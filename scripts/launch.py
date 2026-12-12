"""Portable Windows GUI entry point and offline packaging check."""

import sys
import tempfile
import tkinter as tk
from pathlib import Path

from shareshield.core import export, scan
from shareshield.gui import ShareShieldApp, main


def smoke_test(marker: Path) -> None:
    """Exercise Tk and the complete copy path on synthetic data only."""
    root = tk.Tk()
    try:
        app = ShareShieldApp(root)
        root.update()
        if not root.title().startswith("ShareShield"):
            raise RuntimeError("The dashboard did not start")
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            source = parent / "sample"
            source.mkdir()
            sample = source / "contact.txt"
            original = "Contact demo" + "@" + "example.invalid"
            sample.write_text(original, encoding="utf-8")
            app.result = scan(source)
            app.refresh()
            app.filter.set("Potential findings")
            app.refresh()
            root.update()
            rows = app.tree.get_children()
            if len(rows) != 1:
                raise RuntimeError("Dashboard scan failed")
            app.tree.selection_set(rows[0])
            app.show_details()
            details = app.details.get("1.0", "end")
            if "EMAIL" not in details or "example.invalid" in details:
                raise RuntimeError("Unexpected review details")
            folder, report = export(app.result, parent)
            clean = (folder / "files" / sample.name).read_text(encoding="utf-8")
            if clean != "Contact [REDACTED_EMAIL]" or len(report["exported"]) != 1:
                raise RuntimeError("Redaction failed")
            if sample.read_text(encoding="utf-8") != original:
                raise RuntimeError("Original changed")
    finally:
        root.destroy()
    with marker.open("x", encoding="utf-8") as output:
        output.write("GUI_OK\n")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--smoke-test":
        smoke_test(Path(sys.argv[2]))
    else:
        main()
