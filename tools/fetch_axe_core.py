"""Fetch the axe-core build the browser accessibility checks load, verified against the registry's published integrity.

CI and the opt-in e2e test image both call this script, so the version and its SHA-512 live in one place and an
unverified package never reaches a test run. Usage: ``python tools/fetch_axe_core.py [output path]``.
"""

import base64
import hashlib
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

VERSION = "4.14.0"
# The "integrity" value npm publishes for axe-core-4.14.0.tgz (sha512, base64).
SHA512 = "9WTZxEjsZ7b13TH8JPmbV2z8CHbl80/2hm3XPEG4JgNdQLK81IBRXmSxHfMAOkSqQeRxT/0dwNDz2GOm3zzpcQ=="  # pragma: allowlist secret - a public hash
URL = f"https://registry.npmjs.org/axe-core/-/axe-core-{VERSION}.tgz"
DEFAULT_OUTPUT = Path("node_modules/axe-core/axe.min.js")
# The packed tarball is about 1 MiB; anything far larger is not the published package.
MAX_TARBALL_BYTES = 16 * 1024 * 1024


def verified_tarball(data: bytes) -> bytes:
    digest = base64.b64encode(hashlib.sha512(data).digest()).decode()
    if digest != SHA512:
        raise SystemExit(f"axe-core {VERSION} integrity mismatch: expected sha512-{SHA512}, got sha512-{digest}")
    return data


def extract_axe(data: bytes) -> bytes:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.extractfile("package/axe.min.js")
        if member is None:
            raise SystemExit("axe-core tarball has no package/axe.min.js")
        return member.read()


def main(argv: list[str]) -> int:
    output = Path(argv[1]) if len(argv) > 1 else DEFAULT_OUTPUT
    with urllib.request.urlopen(URL, timeout=60) as response:  # noqa: S310 # nosec B310  # fixed https registry URL
        data = response.read(MAX_TARBALL_BYTES + 1)
    if len(data) > MAX_TARBALL_BYTES:
        raise SystemExit("axe-core tarball is larger than expected")
    script = extract_axe(verified_tarball(data))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(script)
    print(f"axe-core {VERSION} verified (sha512) and written to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
