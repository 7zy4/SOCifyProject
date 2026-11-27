import base64
import json
import struct
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def design_tokens() -> dict:
    return json.loads((Path(__file__).resolve().parent.parent / "static" / "design-tokens.json").read_text())


PNG_SIGNATURE = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
MAX_LOGO = 200 * 1024


def png_logo(content: bytes) -> bytes:
    """A team logo: a PNG of at most 200 KiB and 1200 x 600 pixels, or ValueError."""
    if len(content) > MAX_LOGO or not content.startswith(PNG_SIGNATURE) or content[12:16] != b"IHDR":
        raise ValueError("not a PNG logo within 200 KiB")
    width, height = struct.unpack(">II", content[16:24])
    if not (1 <= width <= 1200 and 1 <= height <= 600):
        raise ValueError("logo dimensions out of range")
    return content


def report_fonts() -> list[dict]:
    return design_tokens()["fonts"]


@lru_cache(maxsize=1)
def report_style() -> str:
    root = Path(__file__).resolve().parent.parent / "static"
    faces = []
    for font in report_fonts():
        family, filename, weight = font["family"], font["file"], font["weight"]
        encoded = base64.b64encode((root / "fonts" / filename).read_bytes()).decode()
        faces.append(f'@font-face{{font-family:"{family}";src:url(data:font/woff2;base64,{encoded}) format("woff2");font-weight:{weight};}}')
    tokens = design_tokens()
    palette = ":root{" + "".join(f"--{name}:{values[0]};" for name, values in tokens["colors"].items()) + "}"
    return "".join(faces) + palette + (root / "report.css").read_text()
