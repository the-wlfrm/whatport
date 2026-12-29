from collections.abc import Callable
import re

PatternRule = tuple[re.Pattern[str], Callable[[re.Match[str]], str]]

BANNER_PATTERNS: list[PatternRule] = [
    # Dist denied
    (
        re.compile(r"SSH-[\d.]+-([^\s\r\n]+)"),
        lambda m: f"ssh ({m.group(1)})",
    ),
    (
        re.compile(r"RFB (\d+)\.(\d+)"),
        lambda m: f"vnc ({int(m.group(1))}.{int(m.group(2))})",
    ),
    (
        re.compile(r"^\xff[\xfb-\xfe].", re.S),
        lambda m: "telnet",
    ),
    # WEB
    (
        re.compile(r"HTTP/[\d.]+\s+\d+.*?^Server:\s*([^\r\n]+)", re.I | re.S | re.M),
        lambda m: f"http ({m.group(1).strip()})",
    ),
    (
        re.compile(r"HTTP/[\d.]+\s+\d+"),
        lambda m: "http",
    ),
    # Email
    (
        re.compile(r"^220[^\r\n]*E?SMTP[^\r\n]*", re.I | re.M),
        lambda m: "smtp",
    ),
    (
        re.compile(
            r"^220[^\r\n]*(?:FTP|vsFTPd|ProFTPD|Pure-FTPd|FileZilla)[^\r\n]*",
            re.I | re.M,
        ),
        lambda m: "ftp",
    ),
    (
        re.compile(r"^\+OK[^\r\n]*", re.I | re.M),
        lambda m: "pop3",
    ),
    (
        re.compile(r"^\* OK[^\r\n]*IMAP[^\r\n]*", re.I | re.M),
        lambda m: "imap",
    ),
    # DB and Cache
    (
        re.compile(r"^.{4}\x0a([0-9]+\.[0-9]+\.[0-9]+[^\x00]*)\x00", re.S),
        lambda m: f"mysql ({m.group(1)})",
    ),
    (
        re.compile(r"^-ERR.*(?:wrong number of arguments|unknown command|NOAUTH)", re.I),
        lambda m: "redis",
    ),
    (
        re.compile(r"redis_version:([0-9.]+)"),
        lambda m: f"redis ({m.group(1)})",
    ),
    (
        re.compile(r"It looks like you are trying to access MongoDB", re.I),
        lambda m: "mongodb",
    ),
    (
        re.compile(r"^(?:E|R)\x00\x00\x00.*(?:FATAL|PostgreSQL)", re.S),
        lambda m: "postgresql",
    ),
    # Other
    (
        re.compile(r"^VERSION ([0-9.]+)\r\n", re.M),
        lambda m: f"memcached ({m.group(1)})",
    ),
    (
        re.compile(r"^\xffSMB", re.S),
        lambda m: "smb",
    ),
]


def identify_service(banner: str | None) -> str | None:
    if not banner:
        return None
    for pattern, formatter in BANNER_PATTERNS:
        if match := pattern.search(banner):
          return formatter(match)
    return None


