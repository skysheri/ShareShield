import os
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from shareshield.gui import ShareShieldApp
from shareshield.core import scan

@unittest.skipUnless(os.environ.get("SHARESHIELD_GUI_TEST")=="1","GUI test requires display")
class GuiTests(unittest.TestCase):
    def test_window_filter_and_detail(self):
        root=tk.Tk()
        try:
            app=ShareShieldApp(root)
            with tempfile.TemporaryDirectory() as temp:
                p=Path(temp);(p/"sample.txt").write_text("contact: demo"+"@"+"example.invalid")
                (p/"clean.txt").write_text("hello")
                app.result=scan(p);app.refresh();root.update()
                self.assertEqual(len(app.tree.get_children()),2)
                app.filter.set("Potential findings");app.refresh()
                self.assertEqual(len(app.tree.get_children()),1)
                app.tree.selection_set(app.tree.get_children()[0]);app.show_details()
                self.assertIn("EMAIL",app.details.get("1.0","end"))
                self.assertNotIn("demo"+"@"+"example.invalid",app.details.get("1.0","end"))
                app.query.set("nonexistent");root.update()
                self.assertEqual(len(app.tree.get_children()),0)
        finally:
            root.destroy()
