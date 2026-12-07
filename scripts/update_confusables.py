"""Replace the vendored Unicode confusables data (src/mcp_gateway/data/unicode/).

    python scripts/update_confusables.py 18.0.0

Downloads confusables.txt for that Unicode version and Unicode's license from
unicode.org, checks the file's own version line, writes both, and prints the
SHA256 to put in ``mcp_gateway/confusables.py`` (VERSION and SHA256). The
gateway itself never downloads anything: until those two constants change, it
refuses any other file. Run the tests afterwards; review the diff of the data.
"""

from __future__ import annotations

import hashlib
import re
import sys
import urllib.request
from pathlib import Path

TARGET = Path(__file__).resolve().parent.parent / "src" / "mcp_gateway" / "data" / "unicode"
URL = "https://www.unicode.org/Public/{version}/security/confusables.txt"
LICENSE_URL = "https://www.unicode.org/license.txt"
MAX_BYTES = 8 * 1024 * 1024


def fetch(url: str) -> bytes:
    if not url.startswith("https://www.unicode.org/"):
        raise SystemExit(f"refusing to fetch {url}")
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - fixed https host
        data: bytes = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise SystemExit(f"{url} is larger than {MAX_BYTES} bytes")
    return data


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not re.fullmatch(r"\d+\.\d+\.\d+", argv[0]):
        sys.stderr.write("usage: update_confusables.py VERSION (for example 18.0.0)\n")
        return 2
    version = argv[0]
    data = fetch(URL.format(version=version))
    if f"# Version: {version}\n".encode() not in data[:2000]:
        sys.stderr.write(f"the downloaded file does not say Version: {version}\n")
        return 1
    TARGET.mkdir(parents=True, exist_ok=True)
    (TARGET / "confusables.txt").write_bytes(data)
    (TARGET / "LICENSE.txt").write_bytes(fetch(LICENSE_URL))
    digest = hashlib.sha256(data).hexdigest()
    sys.stdout.write(
        f"wrote {TARGET / 'confusables.txt'} ({len(data)} bytes)\n"
        f"now set in src/mcp_gateway/confusables.py:\n"
        f'VERSION = "{version}"\nSHA256 = "{digest}"\n'
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
