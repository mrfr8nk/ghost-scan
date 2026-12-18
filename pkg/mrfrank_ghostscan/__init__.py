"""mrfrank-ghostscan — Ghost V6 scanner launcher with access-code gate.

The scanner source lives in the public repo mrfr8nk/ghost-scan.
Access codes live in <repo>/scanner/access.json. Codes are one-time
per machine (tracked in ~/.ghostscan/used.json).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_URL = "https://github.com/mrfr8nk/ghost-scan.git"
STATE_DIR = Path(os.environ.get("GHOSTSCAN_HOME", str(Path.home() / ".ghostscan")))
REPO_DIR = STATE_DIR / "repo"
USED_FILE = STATE_DIR / "used.json"
TOKEN_ENV = "GHOSTSCAN_TOKEN"  # optional: lets admin commands push to the repo


# ---------------------------------------------------------------- helpers
def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    token = os.environ.get(TOKEN_ENV)
    if token:
        env = dict(os.environ, GH_TOKEN=token)
        cmd = _authed(cmd, token)
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env)
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def _authed(cmd: list[str], token: str) -> list[str]:
    for i, part in enumerate(cmd):
        if part == REPO_URL:
            user = re.sub(r"^(https?://)([^/]+)", rf"\1x:{token}@", REPO_URL)
            cmd = cmd[:i] + [user] + cmd[i + 1:]
            break
    return cmd


def _load_used() -> set:
    if USED_FILE.exists():
        return set(json.loads(USED_FILE.read_text()).get("used", []))
    return set()


def _mark_used(code: str) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    data = {"used": []}
    if USED_FILE.exists():
        data = json.loads(USED_FILE.read_text())
    if code not in data["used"]:
        data["used"].append(code)
    USED_FILE.write_text(json.dumps(data, indent=2))


def _access_json() -> Path:
    return REPO_DIR / "scanner" / "access.json"


def _ensure_repo() -> bool:
    if (REPO_DIR / ".git").exists():
        _run(["git", "-C", str(REPO_DIR), "pull", "--ff-only"])
    else:
        REPO_DIR.parent.mkdir(parents=True, exist_ok=True)
        r = _run(["git", "clone", "--depth", "1", REPO_URL, str(REPO_DIR)])
        if r.returncode != 0:
            print(f"[X] Clone failed:\n{r.stderr.strip()}", file=sys.stderr)
            return False
    return True


# ---------------------------------------------------------------- commands
def run_scanner() -> int:
    if not _ensure_repo():
        return 1
    # install scanner deps locally if missing
    missing = _run([sys.executable, "-c", "import requests, tqdm, colorama"])
    if missing.returncode != 0:
        print("Installing scanner dependencies (first run, needs internet)...")
        req = REPO_DIR / "scanner" / "requirements.txt"
        if req.exists():
            r = _run([sys.executable, "-m", "pip", "install", "-q", str(req)])
            if r.returncode != 0:
                print(f"[X] Dependency install failed:\n{r.stderr}", file=sys.stderr)
                return 1
    access = _access_json()
    if not access.exists():
        print("[X] access.json not found in repo.", file=sys.stderr)
        return 1
    # point the scanner's local gate at the live access.json + used codes
    os.environ["GHOSTSCAN_ACCESS_JSON"] = str(access)
    os.environ["GHOSTSCAN_USED_JSON"] = str(USED_FILE)
    print("Ghost V6 scanner — entering scanner...")
    r = subprocess.run([sys.executable, str(REPO_DIR / "scanner" / "scanner.py")],
                       cwd=str(REPO_DIR / "scanner"),
                       env={**os.environ, "GHOSTSCAN_LOCAL": "1"})
    return r.returncode


def add_code(code: str, note: str = "") -> int:
    if not re.fullmatch(r"[0-9A-Za-z-]{4,32}", code):
        print("Codes must be 4-32 chars (letters, digits, dash).", file=sys.stderr)
        return 1
    if not _ensure_repo():
        return 1
    access = _access_json()
    data = json.loads(access.read_text())
    codes = data.setdefault("codes", {})
    if code in codes:
        print(f"[!] {code} already exists in access.json.", file=sys.stderr)
        return 1
    codes[code] = {"note": note, "used": False,
                   "created": __import__("datetime").date.today().isoformat()}
    access.write_text(json.dumps(data, indent=2) + "\n")
    if os.environ.get(TOKEN_ENV):
        _run(["git", "-C", str(REPO_DIR), "add", "scanner/access.json"])
        _run(["git", "-C", str(REPO_DIR), "-c", "user.email=mrfr8nk@users.noreply.github.com",
              "-c", "user.name=mrfr8nk", "commit", "-m", f"add code {code}"])
        r = _run(["git", "-C", str(REPO_DIR), "push"])
        if r.returncode != 0:
            print(f"[!] Local code added, but push failed:\n{r.stderr}", file=sys.stderr)
            return 1
        print(f"[OK] {code} added and pushed to the public repo.")
    else:
        print(f"[OK] {code} added to local access.json.")
        print(f"     Set {TOKEN_ENV} (a token with repo write access) to push it live.")
    return 0


def list_codes() -> int:
    if not _ensure_repo():
        return 1
    access = _access_json()
    data = json.loads(access.read_text())
    codes = data.get("codes", {})
    used = _load_used()
    if not codes:
        print("No codes in access.json. Add one: ghostscan add <CODE> [note]")
        return 0
    print(f"{'CODE':<12} {'USED':<6} NOTE")
    for c, meta in codes.items():
        state = "yes" if (c in used or meta.get("used")) else "no"
        print(f"{c:<12} {state:<6} {meta.get('note','')}")
    return 0


def mark_global_used(code: str) -> int:
    """Flip 'used': true in the public access.json (revokes code everywhere)."""
    if not _ensure_repo():
        return 1
    access = _access_json()
    data = json.loads(access.read_text())
    codes = data.get("codes", {})
    if code not in codes:
        print(f"[X] {code} not in access.json.", file=sys.stderr)
        return 1
    codes[code]["used"] = True
    access.write_text(json.dumps(data, indent=2) + "\n")
    _mark_used(code)
    if os.environ.get(TOKEN_ENV):
        _run(["git", "-C", str(REPO_DIR), "add", "scanner/access.json"])
        _run(["git", "-C", str(REPO_DIR), "-c", "user.email=mrfr8nk@users.noreply.github.com",
              "-c", "user.name=mrfr8nk", "commit", "-m", f"revoke code {code}"])
        r = _run(["git", "-C", str(REPO_DIR), "push"])
        if r.returncode != 0:
            print(f"[!] Marked locally, push failed:\n{r.stderr}", file=sys.stderr)
            return 1
        print(f"[OK] {code} revoked globally.")
    else:
        print(f"[OK] {code} marked used locally. Set {TOKEN_ENV} to revoke it for everyone.")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        return run_scanner()
    cmd = args[0]
    if cmd in ("run", "start"):
        return run_scanner()
    if cmd == "add" and len(args) >= 2:
        note = " ".join(args[2:]) if len(args) > 2 else ""
        return add_code(args[1], note)
    if cmd in ("list", "codes"):
        return list_codes()
    if cmd == "revoke" and len(args) >= 2:
        return mark_global_used(args[1])
    if cmd in ("help", "-h", "--help"):
        print(__doc__)
        print("\nUsage:\n"
              "  ghostscan                 run the scanner (asks for a code)\n"
              "  ghostscan add CODE [note] add a code to the public access.json\n"
              "  ghostscan list            list codes + used state\n"
              "  ghostscan revoke CODE     mark a code used everywhere (pushes)\n"
              f"\nSet {TOKEN_ENV}=your_token to make add/revoke push to the repo.")
        return 0
    print(f"[X] Unknown command: {cmd}. Try 'ghostscan help'.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
