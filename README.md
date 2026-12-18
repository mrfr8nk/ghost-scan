# Ghost V6 Scanner

Access is gated by a one-time code. You get the code from the seller; the
package verifies it before launching the scanner.

## Install (Python 3.9+)

```bash
pip install mrfrank-ghostscan
```

## Run

```bash
ghostscan run
```

On first run it clones this repository, then asks:

```
ACCESS REQUIRED - enter your code:
```

Type the code you were given and press Enter. On success the scanner
starts.

## One-time codes

Each code works **once per machine**. After you use it, it will be
rejected on any later run on that machine. The usage record lives in
`~/.local/share/ghostscan/used.json` (override the location with the
`GHOSTSCAN_HOME` environment variable).

## What's in this repository

- `scanner/` — the scanner source.
- `scanner/access.json` — the live list of valid codes (managed by the
  seller; codes are added or revoked here).

## Troubleshooting

- **`Invalid or already-used code`** — the code was already used on this
  machine, is mistyped, or has been revoked. Ask the seller for a new one.
- **Clone fails** — needs internet and git. The package clones this repo
  on first run; make sure `git` is installed and not blocked by a proxy.
- **Reinstall to get a fresh start (only if you have a NEW code)** —
  delete `~/.local/share/ghostscan/` and re-run. This does NOT reset a
  globally revoked code.
