"""Bounded scanner and verified export. No original file is ever rewritten."""
from __future__ import annotations
import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from .formats import MAX_FILE, Finding, inspect
from .rules import find, safe_display

MAX_ENTRIES=20_000
MAX_TOTAL=512*1024*1024
SKIP_DIRS={".git",".svn",".hg","node_modules","__pycache__",".venv","venv"}
SENSITIVE_NAMES={"id_rsa","id_ed25519","id_dsa","id_ecdsa",".npmrc",".pypirc","credentials.json","secrets.json"}

def _linklike(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st,"st_file_attributes",0) & getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0))

class ShieldError(Exception):
    pass

@dataclass
class FileResult:
    relative: str
    kind: str
    findings: list[Finding]
    digest: str | None
    eligible: bool
    reason: str = ""

    @property
    def status(self) -> str:
        return "Excluded" if not self.eligible else "Cleanable" if self.findings else "No matches"

    def public(self) -> dict:
        return {"path":safe_display(self.relative),"kind":self.kind,"status":self.status,
                "reason":self.reason,"findings":[{"rule":f.rule,"severity":f.severity,"location":f.location,"action":f.action} for f in self.findings]}

@dataclass
class Scan:
    source: Path
    directory: bool
    files: list[FileResult]=field(default_factory=list)
    complete: bool=True
    omitted: int=0

    def public(self) -> dict:
        return {"schema":1,"complete":self.complete,"omitted_entries":self.omitted,
                "summary":{"reviewed":len(self.files),"findings":sum(len(f.findings) for f in self.files),
                           "eligible":sum(f.eligible for f in self.files)},
                "files":[f.public() for f in self.files]}

def _read(path: Path) -> bytes:
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or _linklike(before):
        raise ShieldError("Not a regular file")
    if before.st_size>MAX_FILE:
        raise ShieldError("File exceeds 32 MiB limit")
    flags=os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    fd=os.open(path,flags)
    with os.fdopen(fd,"rb") as stream:
        actual=os.fstat(stream.fileno())
        if not stat.S_ISREG(actual.st_mode) or (actual.st_ino,actual.st_dev)!=(before.st_ino,before.st_dev):
            raise ShieldError("File changed during inspection")
        data=stream.read(MAX_FILE+1)
        after=os.fstat(stream.fileno())
        if len(data)>MAX_FILE or len(data)!=before.st_size or (after.st_size,after.st_mtime_ns)!=(before.st_size,before.st_mtime_ns):
            raise ShieldError("File changed during inspection")
        return data

def _name_hits(relative:str)->list[Finding]:
    return [Finding(x.rule,x.severity,"file or folder name","exclude") for x in find(relative)]

def _inspect_one(path:Path,relative:str)->FileResult:
    hits=_name_hits(relative)
    if path.name.lower() in SENSITIVE_NAMES or path.name.lower()==".env" or path.name.lower().startswith(".env."):
        return FileResult(relative,"Sensitive filename",hits+[Finding("SENSITIVE_FILENAME","high","file name","exclude")],None,False,"Credential-like filename; excluded by default")
    try:
        data=_read(path)
        result=inspect(data,path.suffix,path.name)
        return FileResult(relative,result.kind,hits+result.findings,hashlib.sha256(data).hexdigest(),
                          result.output is not None and not hits,
                          "Sensitive pattern in pathname; rename manually" if hits else result.reason)
    except (OSError,ShieldError):
        return FileResult(relative,"Unverified",hits,None,False,"Unreadable, changed, non-regular or oversized file")

def scan(source:Path, progress:Callable[[int],None]|None=None)->Scan:
    source=source.absolute()
    if _linklike(source.lstat()) or not (source.is_dir() or source.is_file()):
        raise ShieldError("Choose a regular file or real directory")
    result=Scan(source,source.is_dir())
    total=0
    entries=0

    def record(path:Path,relative:str)->None:
        nonlocal total
        try: size=path.lstat().st_size
        except OSError: size=0
        if total+size>MAX_TOTAL:
            result.complete=False
            result.files.append(FileResult(relative,"Unverified",[],None,False,"Scan byte budget exceeded"))
            return
        total+=size
        result.files.append(_inspect_one(path,relative))
        if progress: progress(len(result.files))

    def visit(directory:Path)->None:
        nonlocal entries
        try:
            with os.scandir(directory) as it:
                for item in it:
                    entries+=1
                    if entries>MAX_ENTRIES:
                        result.complete=False
                        return
                    p=Path(item.path)
                    relative=p.relative_to(source).as_posix()
                    if _linklike(item.stat(follow_symlinks=False)):
                        result.files.append(FileResult(relative,"Symlink",_name_hits(relative),None,False,"Symbolic links are not followed"))
                    elif item.is_dir(follow_symlinks=False):
                        if item.name in SKIP_DIRS:
                            result.omitted+=1
                            result.files.append(FileResult(relative,"Excluded directory",[],None,False,"Dependency/cache or version-control directory omitted"))
                        else:
                            visit(p)
                            if entries>MAX_ENTRIES: return
                    elif item.is_file(follow_symlinks=False):
                        record(p,relative)
                    else:
                        result.files.append(FileResult(relative,"Special",[],None,False,"Non-regular file"))
        except (OSError,RecursionError):
            result.complete=False
            result.omitted+=1

    if result.directory: visit(source)
    else: record(source,source.name)
    result.files.sort(key=lambda f:f.relative.casefold())
    return result

def _safe_source(scan_result:Scan, relative:str)->Path:
    if _linklike(scan_result.source.lstat()):
        raise ShieldError("Source changed to a link")
    if not scan_result.directory:
        if scan_result.source.name!=relative:
            raise ShieldError("File no longer matches scan")
        return scan_result.source
    parts=Path(relative).parts
    if not parts or Path(relative).is_absolute() or any(x in {"..",".",""} for x in parts):
        raise ShieldError("Invalid relative path")
    current=scan_result.source
    for part in parts:
        current=current/part
        if _linklike(current.lstat()):
            raise ShieldError("Path changed to a symbolic link")
    if not current.resolve().is_relative_to(scan_result.source.resolve()):
        raise ShieldError("Path leaves selected directory")
    return current

def export(scan_result:Scan, parent:Path, selected:set[str]|None=None)->tuple[Path,dict]:
    """Create a new directory and export only verified eligible selections."""
    parent=parent.resolve()
    source=scan_result.source.resolve()
    if not parent.is_dir():
        raise ShieldError("Choose an existing destination folder")
    if scan_result.directory and parent.is_relative_to(source):
        raise ShieldError("Destination must be outside the source directory")
    if not scan_result.complete:
        raise ShieldError("Scan incomplete; narrow the source and scan again")
    output=Path(tempfile.mkdtemp(prefix="ShareShield-clean-",dir=parent))
    summary={"schema":1,"exported":[],"excluded":[]}
    for item in scan_result.files:
        if selected is not None and item.relative not in selected:
            continue
        public_path=safe_display(item.relative)
        if not item.eligible:
            summary["excluded"].append({"path":public_path,"reason":item.reason})
            continue
        try:
            p=_safe_source(scan_result,item.relative)
            data=_read(p)
            if hashlib.sha256(data).hexdigest()!=item.digest:
                raise ShieldError("File changed since scan; rescan required")
            inspected=inspect(data,p.suffix,p.name)
            if inspected.output is None or _name_hits(item.relative):
                raise ShieldError("File is no longer eligible")
            # A selected source filename may collide with the internal report name;
            # all content goes in a separate child directory.
            dest=output/"files"/item.relative
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open("xb") as f:
                f.write(inspected.output)
            summary["exported"].append({"path":public_path,"redactions":len(inspected.findings)})
        except (OSError,ShieldError,ValueError):
            summary["excluded"].append({"path":public_path,"reason":"Changed, unreadable, incompatible or not safely exportable"})
    (output/"review.json").write_text(json.dumps(summary,indent=2,ensure_ascii=True)+"\n",encoding="utf-8")
    return output,summary

def write_report(result:Scan, path:Path)->None:
    # Explicit export, never overwrite any existing file.
    with path.open("x",encoding="utf-8") as f:
        json.dump(result.public(),f,indent=2,ensure_ascii=True)
        f.write("\n")
