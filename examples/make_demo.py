"""Generate synthetic examples in a new directory without overwriting files."""
from pathlib import Path
import tempfile

root=Path(tempfile.mkdtemp(prefix="shareshield-demo-"))
(root/"contact.txt").write_text("Contact: "+"demo"+"@"+"example.invalid"+"\n",encoding="utf-8")
(root/"notes.md").write_text("# Example\nThis is a fictional document.\n",encoding="utf-8")
(root/"config.txt").write_text('password = "synthetic-demo-secret"\n',encoding="utf-8")
(root/"unsupported.pdf").write_bytes(b"Not a real PDF; demonstrates exclusion.")
print(root)
