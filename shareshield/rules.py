"""Heuristic recognition. Raw matches are never included in a report."""
from __future__ import annotations
import re
from dataclasses import dataclass

@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    pattern: re.Pattern
    group: int = 0

RULES = (
    Rule("PRIVATE_KEY", "high", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    Rule("GITHUB_TOKEN", "high", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    Rule("AWS_ACCESS_KEY", "high", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    Rule("BEARER_TOKEN", "high", re.compile(r"(?i)\bbearer[ \t]+([A-Za-z0-9._~+/-]{12,}={0,2})", re.ASCII), 1),
    Rule("JWT", "high", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{8,}\b")),
    Rule("QUOTED_SECRET", "high", re.compile(r"""(?im)\b(?:password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret|secret[_-]?key|aws_secret_access_key)\b["']?\s*[:=]\s*"([^"\r\n]{4,})" """.strip()), 1),
    Rule("SINGLE_QUOTED_SECRET", "high", re.compile(r"""(?im)\b(?:password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret|secret[_-]?key|aws_secret_access_key)\b["']?\s*[:=]\s*'([^'\r\n]{4,})'"""), 1),
    Rule("SECRET_ASSIGNMENT", "high", re.compile(r"""(?im)\b(?:password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret|secret[_-]?key|aws_secret_access_key)\b["']?\s*[:=]\s*["']?([^\s"',;<>}{]{4,})"""), 1),
    Rule("EMAIL", "medium", re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.UNICODE)),
    Rule("WINDOWS_HOME", "medium", re.compile(r"(?i)\b[A-Z]:[\\/]Users[\\/][^\\/\r\n\t\"'<>|]+")),
    Rule("UNIX_HOME", "medium", re.compile(r"(?<![\w/])/(?:home|Users)/[^/\s\"'<>]+")),
    Rule("IPV4_PRIVATE", "low", re.compile(r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\d.])")),
)

@dataclass(frozen=True)
class Match:
    start: int
    end: int
    rule: str
    severity: str
    line: int

def find(text: str) -> list[Match]:
    candidates = []
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            start, end = m.span(rule.group)
            raw = m.group(rule.group)
            if raw.startswith("[REDACTED_") or raw.lower() in {"changeme", "your_password", "example", "placeholder", "redacted", "null", "true", "false"}:
                continue
            candidates.append((start,end,rule))
            if len(candidates)>100_000:
                raise ValueError("Too many matches")
    # Resolve overlaps with higher severity, then longer match, then earlier position.
    priority={"high":0,"medium":1,"low":2}
    candidates.sort(key=lambda x:(x[0], priority[x[2].severity], -(x[1]-x[0])))
    merged=[]
    for start,end,rule in candidates:
        if merged and start < merged[-1][1]:
            oldstart,oldend,oldrule=merged[-1]
            merged[-1]=(oldstart,max(oldend,end),min((oldrule,rule),key=lambda r:priority[r.severity]))
        else:
            merged.append((start,end,rule))
    # Count line breaks incrementally, rather than scanning prefix for every match.
    result=[]
    last=0
    line=1
    for start,end,rule in merged:
        line += text.count("\n", last, start)
        result.append(Match(start,end,rule.name,rule.severity,line))
        last=start
    return result

def redact(text: str) -> tuple[str,list[Match]]:
    matches=find(text)
    pieces=[]
    last=0
    for hit in matches:
        pieces.extend((text[last:hit.start], "[REDACTED_"+hit.rule+"]"))
        last=hit.end
    pieces.append(text[last:])
    return "".join(pieces),matches

def safe_display(value: str) -> str:
    return redact(value)[0]
