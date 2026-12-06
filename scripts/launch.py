"""Windows executable entry point; the smoke flag is used by release CI."""
import sys
from pathlib import Path
import tkinter as tk
from shareshield.gui import ShareShieldApp, main

if len(sys.argv) == 3 and sys.argv[1] == "--smoke-test":
    root = tk.Tk()
    app = ShareShieldApp(root)
    root.update_idletasks()
    root.update()
    assert root.title().startswith("ShareShield")
    root.destroy()
    Path(sys.argv[2]).write_text("GUI_OK\n", encoding="utf-8")
else:
    main()
