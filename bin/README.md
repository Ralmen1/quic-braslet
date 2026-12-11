# WinDivert 2.2.2 Driver Directory

This folder holds the official signed Windows packet-diversion driver files required at runtime:
- `WinDivert.dll` (x64)
- `WinDivert64.sys` (x64)

Binary driver files are intentionally excluded from Git commits. Download them automatically with:

```bash
python scripts/fetch_windivert.py
```

WinDivert is Copyright (C) basil00 and dual-licensed under the GNU LGPLv3 / GPLv2:
https://github.com/basil00/WinDivert
