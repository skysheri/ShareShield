"""A desktop workflow: choose, inspect, review, export. No network or telemetry."""
from __future__ import annotations
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from . import __version__
from .core import Scan, ShieldError, scan, export, write_report
from .rules import safe_display

BG="#101820"
PANEL="#18242e"
FG="#e6f0f4"
MUTED="#9bb0bc"
ACCENT="#6ee2b5"
RED="#ff9990"
AMBER="#f2c776"

class ShareShieldApp:
    def __init__(self,root:tk.Tk):
        self.root=root
        root.title(f"ShareShield {__version__} — private file review")
        root.geometry("1150x760")
        root.minsize(820,580)
        root.configure(bg=BG)
        self.result:Scan|None=None
        self.source:Path|None=None
        self.busy=False
        self.events=queue.Queue()
        self.index={}
        self.query=tk.StringVar()
        self.filter=tk.StringVar(value="All files")
        self.status=tk.StringVar(value="Choose a file or folder to begin.")
        self.selection=tk.StringVar(value="No source selected")
        self.count=tk.StringVar(value="0 files")
        self.metrics=[tk.StringVar(value="—") for _ in range(4)]
        style=ttk.Style(root)
        style.theme_use("clam")
        style.configure(".",background=BG,foreground=FG,fieldbackground=PANEL,font=("Segoe UI",10))
        style.configure("TFrame",background=BG)
        style.configure("TLabel",background=BG,foreground=FG)
        style.configure("Muted.TLabel",foreground=MUTED)
        style.configure("Title.TLabel",font=("Segoe UI",25,"bold"),foreground=FG)
        style.configure("Brand.TLabel",font=("Segoe UI",10,"bold"),foreground=ACCENT)
        style.configure("TButton",padding=(10,7),background=PANEL,foreground=FG)
        style.map("TButton",background=[("active","#294653"),("disabled","#1b2932")],foreground=[("disabled","#82919a")])
        style.configure("Accent.TButton",background="#23785f",foreground="#ffffff")
        style.map("Accent.TButton",background=[("active","#328a70"),("disabled","#263b37")])
        style.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=FG,rowheight=29,borderwidth=0)
        style.configure("Treeview.Heading",background="#263845",foreground=FG,font=("Segoe UI",10,"bold"))
        style.map("Treeview",background=[("selected","#345461")],foreground=[("selected","#ffffff")])
        style.configure("TEntry",fieldbackground=PANEL,foreground=FG,insertcolor=FG)
        style.configure("TCombobox",fieldbackground=PANEL,foreground=FG)
        style.map("TCombobox",fieldbackground=[("readonly",PANEL)],foreground=[("readonly",FG)])
        style.configure("Horizontal.TProgressbar",background=ACCENT,troughcolor=PANEL)
        main=ttk.Frame(root,padding=(24,18))
        main.pack(fill="both",expand=True)
        ttk.Label(main,text="SHARESHIELD  /  LOCAL-FIRST PRIVACY",style="Brand.TLabel").pack(anchor="w")
        ttk.Label(main,text="Review before you share.",style="Title.TLabel").pack(anchor="w",pady=(5,1))
        ttk.Label(main,text="Find potential sensitive data and create a separate, reviewed copy.",style="Muted.TLabel").pack(anchor="w")
        top=ttk.Frame(main)
        top.pack(fill="x",pady=(17,12))
        self.filebtn=ttk.Button(top,text="Choose file",command=self.choose_file)
        self.folderbtn=ttk.Button(top,text="Choose folder",command=self.choose_folder)
        self.scanbtn=ttk.Button(top,text="Scan again",command=self.start_scan)
        self.filebtn.pack(side="left",padx=(0,7));self.folderbtn.pack(side="left",padx=(0,7));self.scanbtn.pack(side="left")
        ttk.Label(top,textvariable=self.selection,style="Muted.TLabel",wraplength=480).pack(side="left",padx=14,fill="x",expand=True)
        metrics=ttk.Frame(main);metrics.pack(fill="x",pady=(0,14))
        for i,(title,color) in enumerate(zip(("FILES REVIEWED","POTENTIAL FINDINGS","ELIGIBLE COPIES","EXCLUDED"),(FG,AMBER,ACCENT,RED))):
            frame=tk.Frame(metrics,bg=PANEL,padx=13,pady=9)
            frame.grid(row=0,column=i,sticky="nsew",padx=(0,7) if i<3 else 0)
            metrics.columnconfigure(i,weight=1)
            tk.Label(frame,text=title,font=("Segoe UI",9,"bold"),bg=PANEL,fg=MUTED).pack(anchor="w")
            tk.Label(frame,textvariable=self.metrics[i],font=("Segoe UI",23,"bold"),bg=PANEL,fg=color).pack(anchor="w")
        filters=ttk.Frame(main);filters.pack(fill="x",pady=(0,8))
        ttk.Label(filters,text="Search").pack(side="left")
        field=ttk.Entry(filters,textvariable=self.query,width=32)
        field.pack(side="left",padx=(8,15),fill="x",expand=True)
        combo=ttk.Combobox(filters,textvariable=self.filter,values=("All files","Potential findings","Eligible copies","Excluded"),state="readonly",width=20)
        combo.pack(side="left")
        ttk.Label(filters,textvariable=self.count,style="Muted.TLabel").pack(side="left",padx=12)
        pane=ttk.Panedwindow(main,orient="horizontal");pane.pack(fill="both",expand=True)
        left=ttk.Frame(pane);right=ttk.Frame(pane,padding=(10,0,0,0))
        pane.add(left,weight=3);pane.add(right,weight=2)
        cols=("path","type","status","hits")
        self.tree=ttk.Treeview(left,columns=cols,show="headings",selectmode="extended")
        for col,title,width in zip(cols,("Relative file","Format","Result","Findings"),(250,90,100,65)):
            self.tree.heading(col,text=title);self.tree.column(col,width=width,minwidth=50,stretch=col=="path")
        scroll=ttk.Scrollbar(left,orient="vertical",command=self.tree.yview);self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left",fill="both",expand=True);scroll.pack(side="right",fill="y")
        self.tree.tag_configure("Excluded",foreground=RED);self.tree.tag_configure("Cleanable",foreground=AMBER)
        self.tree.tag_configure("No matches",foreground=ACCENT)
        ttk.Label(right,text="REVIEW DETAILS",style="Brand.TLabel").pack(anchor="w",pady=(0,8))
        self.details=tk.Text(right,bg=PANEL,fg=FG,insertbackground=FG,wrap="word",relief="flat",padx=13,pady=12,font=("Segoe UI",10),state="disabled",highlightthickness=0)
        self.details.pack(fill="both",expand=True)
        self.set_details("Select a row to review categories and locations.\n\nRaw matches are never displayed. A no-match result is not proof that a file has no private information.")
        self.tree.bind("<<TreeviewSelect>>",self.show_details)
        self.query.trace_add("write",lambda *_:self.refresh())
        combo.bind("<<ComboboxSelected>>",lambda _:self.refresh())
        bottom=ttk.Frame(main);bottom.pack(fill="x",pady=(12,0))
        self.reportbtn=ttk.Button(bottom,text="Save review JSON",command=self.save_report);self.reportbtn.pack(side="left")
        self.selectedbtn=ttk.Button(bottom,text="Export selection",command=lambda:self.start_export(True));self.selectedbtn.pack(side="right",padx=(8,0))
        self.exportbtn=ttk.Button(bottom,text="Export eligible copies",style="Accent.TButton",command=lambda:self.start_export(False));self.exportbtn.pack(side="right")
        self.bar=ttk.Progressbar(main,mode="indeterminate");self.bar.pack(fill="x",pady=(12,5))
        ttk.Label(main,textvariable=self.status,style="Muted.TLabel",wraplength=1000).pack(anchor="w")
        ttk.Label(main,text="No uploads · No telemetry · Originals untouched · Review exported files manually",style="Muted.TLabel").pack(anchor="w",pady=(4,0))
        self.set_busy(False)
        self.root.after(75,self.poll)

    def set_details(self,value):
        self.details.configure(state="normal");self.details.delete("1.0","end");self.details.insert("1.0",value);self.details.configure(state="disabled")

    def set_busy(self,busy):
        self.busy=busy
        for b in (self.filebtn,self.folderbtn): b.configure(state="disabled" if busy else "normal")
        self.scanbtn.configure(state="normal" if self.source and not busy else "disabled")
        self.reportbtn.configure(state="normal" if self.result and not busy else "disabled")
        exportable=bool(self.result and self.result.complete and any(f.eligible for f in self.result.files) and not busy)
        for b in (self.exportbtn,self.selectedbtn): b.configure(state="normal" if exportable else "disabled")
        if busy:self.bar.start(12)
        else:self.bar.stop()

    def choose_file(self):
        p=filedialog.askopenfilename(parent=self.root)
        if p:self.source=Path(p);self.start_scan()

    def choose_folder(self):
        p=filedialog.askdirectory(parent=self.root,mustexist=True)
        if p:self.source=Path(p);self.start_scan()

    def start_scan(self):
        if self.busy or not self.source:return
        source=self.source
        self.selection.set(safe_display(source.name))
        self.result=None;self.refresh();self.set_busy(True);self.status.set("Inspecting selected source…")
        def worker():
            try:self.events.put(("scan",scan(source,lambda n:self.events.put(("progress",n)) if n%20==0 else None)))
            except Exception:self.events.put(("error","Could not complete inspection. Check permissions and try a smaller source."))
        threading.Thread(target=worker,daemon=True).start()

    def poll(self):
        try:
            while True:
                kind,value=self.events.get_nowait()
                if kind=="progress":self.status.set(f"Reviewed {value} files…")
                elif kind=="scan":
                    self.result=value;self.set_busy(False);self.refresh()
                    self.status.set("Review results before exporting." if value.complete else "Scan incomplete — export disabled. Choose a smaller source.")
                elif kind=="export":
                    destination,summary=value;self.set_busy(False)
                    self.status.set(f"Exported {len(summary['exported'])}; excluded {len(summary['excluded'])}. Originals unchanged.")
                    messagebox.showinfo("Copy prepared",f"Created: {destination.name}\n\nExported {len(summary['exported'])} files. Excluded {len(summary['excluded'])}. Review the new folder before sharing.",parent=self.root)
                elif kind=="error":
                    self.set_busy(False);self.status.set(value);messagebox.showerror("ShareShield",value,parent=self.root)
        except queue.Empty:pass
        if self.root.winfo_exists():self.root.after(75,self.poll)

    def refresh(self):
        self.tree.delete(*self.tree.get_children());self.index={}
        if not self.result:
            for x in self.metrics:x.set("—")
            self.count.set("0 files")
            return
        fs=self.result.files
        for var,n in zip(self.metrics,(len(fs),sum(len(f.findings) for f in fs),sum(f.eligible for f in fs),sum(not f.eligible for f in fs))):var.set(str(n))
        term=self.query.get().casefold();mode=self.filter.get()
        for i,f in enumerate(fs):
            path=safe_display(f.relative)
            if term not in path.casefold() or (mode=="Potential findings" and not f.findings) or (mode=="Eligible copies" and not f.eligible) or (mode=="Excluded" and f.eligible):continue
            key=str(i);self.index[key]=f
            self.tree.insert("","end",iid=key,values=(path,f.kind,f.status,len(f.findings)),tags=(f.status,))
        self.count.set(f"{len(self.index)} / {len(fs)} files")

    def show_details(self,_=None):
        ids=self.tree.selection()
        if not ids:return
        f=self.index.get(ids[0])
        if not f:return
        lines=[safe_display(f.relative),"",f"Format: {f.kind}",f"Result: {f.status}",""]
        if f.reason:lines.extend([f.reason,""])
        if f.findings:
            for hit in f.findings[:100]:lines.append(f"{hit.severity.upper()} · {hit.rule}\n{hit.location} · {hit.action}\n")
            if len(f.findings)>100:lines.append("Additional findings available in JSON report.")
        else:lines.append("No supported patterns found. This is not a guarantee of privacy.")
        self.set_details("\n".join(lines))

    def save_report(self):
        if not self.result:return
        name=filedialog.asksaveasfilename(parent=self.root,defaultextension=".json",filetypes=[("JSON report","*.json")],initialfile="shareshield-review.json")
        if name:
            try:write_report(self.result,Path(name));self.status.set("Review report saved. Check paths before sharing.")
            except OSError:messagebox.showerror("Cannot save","Choose a new, writable file. Existing files are never overwritten.",parent=self.root)

    def start_export(self,selected):
        if not self.result or not self.result.complete or self.busy:return
        selection={self.index[i].relative for i in self.tree.selection() if i in self.index} if selected else None
        if selected and not selection:messagebox.showinfo("Select files","Select one or more rows first.",parent=self.root);return
        parent=filedialog.askdirectory(parent=self.root,mustexist=True,title="Choose parent for the new clean-copy folder")
        if not parent:return
        if not messagebox.askyesno("Review before export","Create a separate copy of eligible files? Detected patterns are redacted; image metadata is removed. Unsupported and Office files are excluded. Text may change meaning and images may change orientation or color. Manually review the copy before sharing.",parent=self.root):return
        result=self.result;self.set_busy(True);self.status.set("Preparing a separate copy…")
        def worker():
            try:self.events.put(("export",export(result,Path(parent),selection)))
            except ShieldError as exc:self.events.put(("error",str(exc)))
            except Exception:self.events.put(("error","Could not prepare the copy. Check destination permissions."))
        threading.Thread(target=worker,daemon=True).start()

def main():
    root=tk.Tk();ShareShieldApp(root);root.mainloop()

if __name__=="__main__":main()
