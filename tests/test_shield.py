import io
import json
import os
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

from shareshield.rules import find,redact
from shareshield.formats import inspect,PNG_SIG
from shareshield.core import scan,export,write_report,ShieldError
from shareshield.cli import main

EMAIL="sample"+"@"+"example.invalid"
TOKEN="ghp_"+"x"*36
HOME="C:"+chr(92)+"Users"+chr(92)+"ExampleUser"
SECRET="fictional pass phrase"

def chunk(kind,data):
    return struct.pack(">I",len(data))+kind+data+struct.pack(">I",zlib.crc32(kind+data)&0xffffffff)

def png(metadata=True):
    raw=PNG_SIG+chunk(b"IHDR",struct.pack(">IIBBBBB",1,1,8,2,0,0,0))
    if metadata:raw+=chunk(b"tEXt",b"Author\x00Synthetic Person")
    return raw+chunk(b"IDAT",zlib.compress(b"\x00\xff\x00\x00"))+chunk(b"IEND",b"")

def jpeg(metadata=True):
    def seg(code,body):
        return bytes([255,code])+struct.pack(">H",len(body)+2)+body
    # Marker-layout fixture, not a decodable photograph.
    return b"\xff\xd8"+(seg(0xe1,b"Exif\x00\x00synthetic") if metadata else b"")+seg(0xda,b"\x01\x01\x00\x00\x3f\x00")+b"\x15\xff\x00\x16\xff\xd9"

def office(extra=None):
    b=io.BytesIO()
    with zipfile.ZipFile(b,"w") as z:
        z.writestr("[Content_Types].xml","<Types/>")
        z.writestr("docProps/core.xml","<root><creator>Synthetic Person</creator></root>")
        z.writestr("word/document.xml","<root><p>"+EMAIL+"</p></root>")
        if extra:z.writestr(extra,"sample")
    return b.getvalue()

class RuleTests(unittest.TestCase):
    def test_email_redaction(self):
        out,hits=redact("Contact "+EMAIL)
        self.assertEqual(hits[0].rule,"EMAIL")
        self.assertNotIn(EMAIL,out)

    def test_token_redaction(self):
        out,hits=redact(TOKEN)
        self.assertEqual(hits[0].severity,"high")
        self.assertNotIn(TOKEN,out)

    def test_home_path(self):
        out,h=redact(HOME+chr(92)+"Desktop")
        self.assertEqual(h[0].rule,"WINDOWS_HOME")
        self.assertNotIn("ExampleUser",out)

    def test_unix_path(self):
        self.assertEqual(find("/"+"home"+"/"+"fictional"+"/file")[0].rule,"UNIX_HOME")

    def test_assignment_preserves_key(self):
        out,h=redact('password = "fictionalvalue"')
        self.assertTrue(out.startswith('password = "'))
        self.assertNotIn("fictionalvalue",out)

    def test_quoted_secret_with_spaces(self):
        out,h=redact('password = "'+SECRET+'"')
        self.assertNotIn("pass phrase",out)
        self.assertEqual(find(out),[])

    def test_private_key_block(self):
        value="-----BEGIN PRIVATE KEY-----\nfictional\n-----END PRIVATE KEY-----"
        self.assertEqual(len(find(value)),1)
        self.assertNotIn("fictional",redact(value)[0])

    def test_overlap(self):
        value='api_key="'+TOKEN+'"'
        out,h=redact(value)
        self.assertEqual(len(h),1)
        self.assertNotIn(TOKEN,out)

    def test_line_numbers(self):
        self.assertEqual(find("a\nb\n"+EMAIL)[0].line,3)

    def test_placeholder(self):
        self.assertEqual(find("password=changeme"),[])
        self.assertEqual(find("[REDACTED_EMAIL]"),[])

class FormatTests(unittest.TestCase):
    def test_text(self):
        r=inspect(EMAIL.encode(),".txt")
        self.assertEqual(len(r.findings),1)
        self.assertNotIn(EMAIL.encode(),r.output)

    def test_utf16(self):
        r=inspect(EMAIL.encode("utf-16"),".txt")
        self.assertNotIn(EMAIL,r.output.decode("utf-16"))

    def test_unsupported_encoding(self):
        self.assertIsNone(inspect(b"\xff\x01",".txt").output)

    def test_binary_as_text(self):
        self.assertIsNone(inspect(b"abc\x00",".txt").output)

    def test_png_strip(self):
        a=inspect(png(),".png")
        self.assertEqual(a.output,png(False))
        self.assertTrue(a.findings)
        self.assertEqual(inspect(a.output,".png").findings,[])

    def test_png_crc(self):
        data=bytearray(png());data[-1]^=1
        self.assertIsNone(inspect(bytes(data),".png").output)

    def test_png_trailing(self):
        self.assertIsNone(inspect(png()+b"extra",".png").output)

    def test_jpeg_strip(self):
        a=inspect(jpeg(),".jpg")
        self.assertEqual(a.output,jpeg(False))
        self.assertTrue(a.findings)

    def test_jpeg_truncated(self):
        self.assertIsNone(inspect(jpeg()[:-2],".jpeg").output)

    def test_office_review(self):
        a=inspect(office(),".docx")
        self.assertIsNone(a.output)
        self.assertIn("OFFICE_METADATA",{x.rule for x in a.findings})
        self.assertIn("EMAIL",{x.rule for x in a.findings})

    def test_office_zip_traversal(self):
        self.assertIsNone(inspect(office("../escape"),".docx").output)
        self.assertEqual(inspect(office("../escape"),".docx").kind,"Unverified")

    def test_unsupported(self):
        self.assertIsNone(inspect(b"PDF content",".pdf").output)

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.src=self.root/"source";self.src.mkdir()
        self.dst=self.root/"out";self.dst.mkdir()
        (self.src/"contact.txt").write_text(EMAIL)
        (self.src/"image.png").write_bytes(png())
        (self.src/"reference.pdf").write_bytes(b"not scanned")
    def tearDown(self): self.tmp.cleanup()

    def test_report_no_raw(self):
        r=scan(self.src)
        s=json.dumps(r.public())
        self.assertNotIn(EMAIL,s)
        self.assertNotIn(str(self.src),s)
        self.assertEqual(r.public()["summary"]["reviewed"],3)

    def test_export_original_untouched(self):
        r=scan(self.src)
        out,summary=export(r,self.dst)
        self.assertEqual((self.src/"contact.txt").read_text(),EMAIL)
        self.assertNotIn(EMAIL,(out/"files/contact.txt").read_text())
        self.assertEqual((out/"files/image.png").read_bytes(),png(False))
        self.assertFalse((out/"files/reference.pdf").exists())
        self.assertEqual(len(summary["exported"]),2)
        self.assertEqual(len(summary["excluded"]),1)

    def test_changed_since_scan(self):
        r=scan(self.src)
        (self.src/"contact.txt").write_text("different")
        out,summary=export(r,self.dst)
        self.assertFalse((out/"files/contact.txt").exists())

    def test_guard_inside_source(self):
        with self.assertRaises(ShieldError):export(scan(self.src),self.src)

    def test_selection(self):
        out,s=export(scan(self.src),self.dst,{"image.png"})
        self.assertEqual(len(s["exported"]),1)
        self.assertFalse((out/"files/contact.txt").exists())

    def test_sensitive_filename(self):
        (self.src/(EMAIL+".txt")).write_text("hello")
        r=scan(self.src)
        item=next(x for x in r.files if EMAIL in x.relative)
        self.assertFalse(item.eligible)
        self.assertNotIn(EMAIL,json.dumps(item.public()))

    @unittest.skipUnless(os.name!="nt","symlink privileges differ on Windows")
    def test_symlink(self):
        outside=self.root/"external.txt";outside.write_text(EMAIL)
        (self.src/"link.txt").symlink_to(outside)
        item=next(f for f in scan(self.src).files if f.relative=="link.txt")
        self.assertFalse(item.eligible)

    def test_ignored_git(self):
        g=self.src/".git";g.mkdir()
        (g/"config").write_text(EMAIL)
        r=scan(self.src)
        self.assertTrue(any(f.relative==".git" and not f.eligible for f in r.files))
        self.assertFalse(any(f.relative==".git/config" for f in r.files))

    def test_single_file(self):
        r=scan(self.src/"contact.txt")
        out,s=export(r,self.dst)
        self.assertTrue((out/"files/contact.txt").exists())

    def test_report_no_overwrite(self):
        p=self.dst/"existing.json";p.write_text("original")
        with self.assertRaises(FileExistsError):write_report(scan(self.src),p)
        self.assertEqual(p.read_text(),"original")

    @patch("shareshield.core.MAX_TOTAL",1)
    def test_budget_incomplete(self):
        r=scan(self.src)
        self.assertFalse(r.complete)
        with self.assertRaises(ShieldError):export(r,self.dst)

    def test_cli_scan_findings(self):
        out=self.dst/"review.json"
        self.assertEqual(main(["scan",str(self.src),"--report",str(out)]),1)
        self.assertTrue(out.exists())

if __name__=="__main__":unittest.main()
