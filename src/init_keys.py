import os
from pathlib import Path
from secrets import token_hex

os.umask(0o077)
root = Path.home() / "rss-capstone" / "private"
root.mkdir(mode=0o700, parents=True, exist_ok=True)
for device in ("sensor-A", "sensor-B"):
    path = root / f"{device}.key"
    try:
        with path.open("x", encoding="ascii") as output:
            output.write(token_hex(32) + "\n")
    except FileExistsError:
        print(f"Existing key preserved for {device}")
    else:
        print(f"Key created for {device}")
