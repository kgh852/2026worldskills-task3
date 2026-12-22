#!/usr/bin/env python3
import os
from pathlib import Path

ROWS = int(os.environ.get('ROWS', 500000))

out_path = Path(__file__).resolve().parent / 'load_user.dump'

with out_path.open('w', encoding='utf-8') as f:
    f.write("INSERT IGNORE INTO user (id, username, email) VALUES\n")
    for i in range(1, ROWS + 1):
        sep = "," if i < ROWS else ";"
        f.write(f"('dbdump{i}','dbdump{i}','dbdump{i}@apdev.kr'){sep}\n")

print(f"Wrote {ROWS} rows to {out_path}")
print(f"File size: {out_path.stat().st_size / 1024 / 1024:.1f} MB")
