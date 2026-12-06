"""Bounded, format-aware metadata inspection and conservative rewriting."""
from __future__ import annotations
import io
import struct
import zipfile
import zlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from .rules import find, redact

MAX_FILE = 32 * 1024 * 1024
MAX_ARCHIVE = 96 * 1024 * 1024
MAX_MEMBERS = 2500
TEXT_EXTENSIONS = {".txt",".md",".rst",".log",".csv",".tsv",".json",".jsonl",".yaml",".yml",".toml",".ini",".cfg",".conf",".env",".xml",".html",".css",".js",".ts",".py",".sh",".ps1",".bat",".cmd",".sql",".java",".go",".rs",".c",".cpp",".h",".rb",".php",".gitignore"}
OOXML = {".docx",".xlsx",".pptx"}

class FormatError(Exception):
    pass

@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    location: str
    action: str

@dataclass
class Inspection:
    kind: str
    findings: list[Finding]
    output: bytes | None
    reason: str = ""

def text_inspect(data: bytes) -> Inspection:
    encoding="utf-8-sig" if data.startswith(b"\xef\xbb\xbf") else "utf-8"
    if data.startswith((b"\xff\xfe",b"\xfe\xff")):
        encoding="utf-16"
    try:
        text=data.decode(encoding)
    except UnicodeError:
        return Inspection("text",[],None,"Unsupported text encoding")
    if "\x00" in text:
        return Inspection("text",[],None,"Unexpected binary data")
    cleaned,matches=redact(text)
    hits=[Finding(x.rule,x.severity,f"line {x.line}","redact") for x in matches]
    if find(cleaned):
        return Inspection("text",hits,None,"Residual pattern detected; manual review required")
    return Inspection("text",hits,cleaned.encode(encoding) if matches else data)

PNG_SIG=b"\x89PNG\r\n\x1a\n"
PNG_KEEP={b"IHDR",b"PLTE",b"IDAT",b"IEND",b"tRNS",b"gAMA",b"cHRM",b"sRGB",b"sBIT",b"bKGD",b"pHYs",b"acTL",b"fcTL",b"fdAT"}

def png_inspect(data: bytes) -> Inspection:
    if not data.startswith(PNG_SIG):
        raise FormatError("Invalid PNG signature")
    i=8
    kept=[PNG_SIG]
    hits=[]
    seen_header=seen_data=seen_end=False
    while i<len(data):
        if i+12>len(data):
            raise FormatError("Truncated PNG chunk")
        size=struct.unpack(">I",data[i:i+4])[0]
        end=i+12+size
        if end>len(data) or size>MAX_FILE:
            raise FormatError("Invalid PNG chunk length")
        kind=data[i+4:i+8]
        body=data[i+4:end-4]
        if zlib.crc32(body)&0xffffffff != struct.unpack(">I",data[end-4:end])[0]:
            raise FormatError("PNG checksum mismatch")
        if not seen_header:
            if kind!=b"IHDR" or size!=13:
                raise FormatError("Invalid PNG header")
            seen_header=True
        elif kind==b"IHDR":
            raise FormatError("Duplicate PNG header")
        if kind==b"IDAT": seen_data=True
        if kind in PNG_KEEP:
            kept.append(data[i:end])
        elif kind[0]&0x20:
            hits.append(Finding("PNG_METADATA","medium","ancillary PNG chunk","strip"))
        else:
            raise FormatError("Unknown critical PNG chunk")
        i=end
        if kind==b"IEND":
            seen_end=True
            if size or i!=len(data):
                raise FormatError("PNG trailing bytes or invalid end")
            break
    if not (seen_header and seen_data and seen_end):
        raise FormatError("Incomplete PNG")
    return Inspection("PNG",hits,b"".join(kept))

def jpeg_inspect(data: bytes) -> Inspection:
    if not data.startswith(b"\xff\xd8"):
        raise FormatError("Invalid JPEG signature")
    i=2
    buf=[data[:2]]
    hits=[]
    scanning=False
    saw_scan=False
    while i<len(data):
        if scanning:
            start=i
            while i<len(data):
                if data[i]!=255:
                    i+=1; continue
                j=i+1
                while j<len(data) and data[j]==255: j+=1
                if j>=len(data):
                    raise FormatError("Truncated JPEG scan")
                code=data[j]
                if code==0 or 0xd0<=code<=0xd7:
                    i=j+1; continue
                break
            buf.append(data[start:i])
            scanning=False
        if i>=len(data) or data[i]!=255:
            raise FormatError("Invalid JPEG marker")
        start=i
        while i<len(data) and data[i]==255: i+=1
        if i>=len(data): raise FormatError("Truncated JPEG marker")
        code=data[i]; i+=1
        if code==0xd9:
            if not saw_scan or i!=len(data):
                raise FormatError("Incomplete JPEG or trailing bytes")
            buf.append(data[start:i])
            return Inspection("JPEG",hits,b"".join(buf))
        if code in (0,0xd8) or 0xd0<=code<=0xd7:
            raise FormatError("Unexpected JPEG marker")
        if code==1:
            buf.append(data[start:i]); continue
        if i+2>len(data): raise FormatError("Truncated JPEG segment")
        size=int.from_bytes(data[i:i+2],"big")
        end=i+size
        if size<2 or end>len(data):
            raise FormatError("Invalid JPEG segment length")
        payload=data[i+2:end]
        # Preserve only structural JFIF/Adobe markers; discard EXIF, XMP,
        # ICC profiles, comments and other application metadata.
        if (0xe0<=code<=0xef and not (code==0xe0 and payload.startswith(b"JFIF\x00") and len(payload)==14 and payload[-2:]==b"\x00\x00") and not (code==0xee and payload.startswith(b"Adobe") and len(payload)==12)) or code==0xfe:
            hits.append(Finding("JPEG_METADATA","medium","JPEG application/comment segment","strip"))
        else:
            buf.append(data[start:end])
        i=end
        if code==0xda:
            scanning=True; saw_scan=True
    raise FormatError("Missing JPEG end marker")

def _safe_xml(data: bytes) -> ET.Element:
    if b"\x00" in data or b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise FormatError("Unsupported XML encoding or declaration")
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise FormatError("Invalid office XML") from exc

def office_inspect(data: bytes) -> Inspection:
    hits=[]
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as source:
            infos=source.infolist()
            names=[x.filename for x in infos]
            if len(infos)>MAX_MEMBERS or sum(x.file_size for x in infos)>MAX_ARCHIVE or len(set(names))!=len(names):
                raise FormatError("Office archive limits or duplicate members")
            if "[Content_Types].xml" not in names:
                raise FormatError("Not an OOXML document")
            if any(x.flag_bits & 1 or x.file_size>MAX_FILE or x.filename.startswith(("/", "\\")) or ".." in x.filename.replace("\\","/").split("/") for x in infos):
                raise FormatError("Encrypted or unsafe office member")
            # Offices can embed images, objects, macros, comments, signatures,
            # hidden content and more. Report metadata only; never copy as clean.
            for info in infos:
                lower=info.filename.lower()
                if lower.startswith("docprops/") and lower.endswith(".xml"):
                    root=_safe_xml(source.read(info))
                    for node in root.iter():
                        key=node.tag.rsplit("}",1)[-1].lower()
                        if key in {"creator","lastmodifiedby","company","manager","title","subject","description","keywords","property"} and ((node.text or "").strip() or list(node)):
                            hits.append(Finding("OFFICE_METADATA","medium","document properties","review"))
                if lower.endswith((".xml",".rels")):
                    raw=source.read(info)
                    root=_safe_xml(raw)
                    values=[]
                    for node in root.iter():
                        if node.text: values.append(node.text)
                        values.extend(node.attrib.values())
                    for match in find("\n".join(values)):
                        hits.append(Finding(match.rule,match.severity,"office XML content","review"))
                        if len(hits)>100_000:
                            raise FormatError("Too many findings")
                if any(x in lower for x in ("comments","embeddings/","vba","customxml/","_xmlsignatures/","media/")):
                    hits.append(Finding("OFFICE_EMBEDDED_CONTENT","medium","embedded content or comments","review"))
    except (zipfile.BadZipFile,RuntimeError,NotImplementedError,OSError) as exc:
        raise FormatError("Unreadable office archive") from exc
    return Inspection("Office",hits,None,"Office documents need manual review; not exported")

def inspect(data: bytes, suffix: str, name: str="") -> Inspection:
    suffix=suffix.lower()
    try:
        if len(data)>MAX_FILE:
            raise FormatError("File exceeds size limit")
        if suffix in TEXT_EXTENSIONS or name.lower() in {".env",".gitignore","dockerfile","makefile"} or name.lower().startswith(".env."):
            return text_inspect(data)
        if suffix==".png": return png_inspect(data)
        if suffix in {".jpg",".jpeg"}: return jpeg_inspect(data)
        if suffix in OOXML: return office_inspect(data)
        return Inspection("Unsupported",[],None,"No supported inspection for this format")
    except (FormatError,ValueError,OverflowError,struct.error,RecursionError) as exc:
        return Inspection("Unverified",[],None,str(exc))
