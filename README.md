# ghost-scan

Scanner source + access codes for the Ghost V6 scanner.

## Install (Termux / Linux)

```
pip install mrfrank-ghostscan
ghostscan
```

Or manual:

```
git clone https://github.com/mrfr8nk/ghost-scan
cd ghost-scan/scanner
pip install -r requirements.txt
python3 scanner.py
```

At the access prompt, enter your 4-digit code. Codes work once per
machine. Codes are managed in `scanner/access.json` — contact
@mrfrankofc on Telegram to get one.
