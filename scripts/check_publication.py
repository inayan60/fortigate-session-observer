"""Check tracked publication artifacts without logging their contents."""
from pathlib import Path
import re, subprocess, sys

RULES = {
    "private-key-material": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "private-ipv4-literal": re.compile(r"\b(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})\b"),
    "credential-bearing-url": re.compile(r"https?://[^/\s:@]+:[^/\s@]+@[a-z0-9.-]+", re.I),
    "personal-home-path": re.compile(r"[A-Z]:[/\\]Users[/\\](?!Public\b|Default\b)[a-z0-9_.-]+", re.I),
}
EXCLUDED = {".pem", ".key", ".pfx", ".p12", ".zip", ".gz", ".sqlite", ".sqlite3", ".db", ".log"}

def main():
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True)
    failures = []
    paths = result.stdout.decode("utf-8").split("\0")
    for name in filter(None, paths):
        path = root / name
        if path.suffix.lower() in EXCLUDED or (path.name.startswith(".env") and path.name not in {".env.example", ".env.sample"}):
            failures.append((name, 0, "excluded-artifact"))
        try:
            text = path.read_bytes().decode("utf-8-sig")
        except UnicodeDecodeError:
            failures.append((name, 0, "binary-needs-review"))
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for rule, pattern in RULES.items():
                for match in pattern.finditer(line):
                    if rule == "credential-bearing-url" and name.startswith("tests/"):
                        from urllib.parse import urlsplit
                        host = urlsplit(match.group(0)).hostname or ""
                        if host == "example.invalid" or host.endswith(".example.invalid"):
                            continue  # Reserved negative-test fixtures, never real credentials.
                    failures.append((name, number, rule))
    for name, line, rule in failures:
        print(f"{name}:{line}: {rule}")
    print(f"Publication artifact checks: {len(list(filter(None, paths)))} files; {len(failures)} findings")
    return bool(failures)

if __name__ == "__main__":
    sys.exit(main())
