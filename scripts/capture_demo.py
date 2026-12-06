"""Capture the genuine desktop UI with fictional inputs only (Xvfb)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox
import subprocess
from shareshield.gui import ShareShieldApp
from shareshield.core import scan

out = Path("docs")
out.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix="shareshield-demo-") as d:
    base = Path(d)
    source = base / "demo-files"; source.mkdir()
    destination = base / "output"; destination.mkdir()
    (source / "notes.txt").write_text("Synthetic contact: demo"+"@"+"example.invalid\n")
    (source / "settings.txt").write_text('password = "fictional-demo-value"\n')
    (source / "readme.md").write_text("# Public demo\nNo identifying information.\n")
    (source / "reference.pdf").write_bytes(b"Synthetic unsupported file")
    root = tk.Tk()
    app = ShareShieldApp(root)
    root.geometry("1240x760+20+20")
    def open_source():
        app.source = source
        app.start_scan()
    def select():
        if not app.result or app.busy:
            root.after(100, select); return
        for i, f in app.index.items():
            if f.relative == "notes.txt":
                app.tree.selection_set(i); app.tree.see(i); app.show_details()
        root.update_idletasks()
        subprocess.run(["scrot","-o","docs/screenshot.png"],check=True)
    def filter_files():
        app.filter.set("Potential findings")
        app.refresh()
        for i in app.index:
            app.tree.selection_set(i); app.show_details(); break
    def export_files():
        app.filter.set("All files"); app.refresh()
        # Only automate the choices in the genuine application's normal export function.
        filedialog.askdirectory=lambda **kw: str(destination)
        messagebox.askyesno=lambda *a, **kw: True
        messagebox.showinfo=lambda *a, **kw: None
        app.start_export(False)
    root.after(1200,open_source)
    root.after(3500,select)
    root.after(7000,filter_files)
    root.after(10500,export_files)
    root.after(15500,root.quit)
    root.mainloop()
    assert (out/"screenshot.png").is_file()
    assert list(destination.glob("ShareShield-clean-*/files/notes.txt"))
    root.destroy()
