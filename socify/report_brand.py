import base64
import io
import json
import struct
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def design_tokens() -> dict:
    return json.loads((Path(__file__).resolve().parent.parent / "static" / "design-tokens.json").read_text())


PNG_SIGNATURE = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
MAX_LOGO = 200 * 1024


PNG_END = bytes([0, 0, 0, 0]) + b"IEND" + bytes([0xAE, 0x42, 0x60, 0x82])


def png_logo(content: bytes) -> bytes:
    """A team logo: a whole, well-formed PNG of at most 200 KiB and 1200 x 600 pixels, or ValueError.

    The header's size is read first, so decoding never allocates more than the largest allowed logo; then every chunk's
    checksum is verified and every pixel decoded, and nothing may follow the end chunk. A file that only starts like a
    PNG never reaches the stored branding, the report renderer or the Word document."""
    from PIL import Image, UnidentifiedImageError

    if len(content) > MAX_LOGO or len(content) < 8 + 25 + 12 or not content.startswith(PNG_SIGNATURE) or content[12:16] != b"IHDR":
        raise ValueError("not a PNG logo within 200 KiB")
    width, height = struct.unpack(">II", content[16:24])
    if not (1 <= width <= 1200 and 1 <= height <= 600):
        raise ValueError("logo dimensions out of range")
    if not content.endswith(PNG_END):
        raise ValueError("the PNG logo does not end with its end chunk")
    try:
        with Image.open(io.BytesIO(content), formats=["PNG"]) as image:
            if image.size != (width, height):
                raise ValueError("logo dimensions out of range")
            image.verify()
        with Image.open(io.BytesIO(content), formats=["PNG"]) as image:
            image.load()
    except (UnidentifiedImageError, OSError, SyntaxError, struct.error, Image.DecompressionBombError) as exc:
        raise ValueError("the PNG logo is damaged") from exc
    return content


def report_fonts() -> list[dict]:
    return design_tokens()["fonts"]


# The PDF is drawn from TrueType copies of the report fonts (static/fonts/report, checked against its manifest): WeasyPrint
# would otherwise decompress every WOFF2 face in pure Python on each render, seconds of CPU inside the isolated renderer's
# budget. Medium and SemiBold have no TrueType copy, so the printed weights map onto the nearest drawn face.
PRINT_FACES = (
    ("IBM Plex Sans Arabic", "IBMPlexSansArabic-Regular.ttf", "400 500"),
    ("IBM Plex Sans Arabic", "IBMPlexSansArabic-Bold.ttf", "600 900"),
    ("Kufam", "Kufam-Regular.ttf", "400 500"),
    ("Kufam", "Kufam-Bold.ttf", "600 900"),
)


# Headings draw only their Arabic with Kufam, as the interface does (static/fonts.css): "Kufam Arabic" is the same file
# limited to the Arabic script, so a Latin reference inside an Arabic heading falls to the text face, whose Latin is
# complete. The wordmark alone uses the whole Kufam face.
ARABIC_RANGE = "U+0600-06FF, U+0750-077F, U+0870-08FF, U+FB50-FDFF, U+FE70-FEFF, U+200C-200D"


def font_faces(family: str, source: str, weight: str) -> list[str]:
    """The @font-face rules for one file: Kufam's also as the Arabic-only heading face."""
    face = f'@font-face{{font-family:"{family}";src:{source};font-weight:{weight};}}'
    if family != "Kufam":
        return [face]
    return [face, f'@font-face{{font-family:"Kufam Arabic";src:{source};font-weight:{weight};unicode-range:{ARABIC_RANGE};}}']


def print_font_files() -> dict[str, Path]:
    """The TrueType files the PDF may load, by their file URL."""
    root = Path(__file__).resolve().parent.parent / "static" / "fonts" / "report"
    return {(root / filename).as_uri(): root / filename for _, filename, _ in PRINT_FACES}


@lru_cache(maxsize=2)
def report_style(print_fonts: bool = False) -> str:
    """The report stylesheet: the bundled WOFF2 faces inline (the downloadable HTML), or for the PDF, the TrueType files."""
    root = Path(__file__).resolve().parent.parent / "static"
    faces = []
    if print_fonts:
        directory = root / "fonts" / "report"
        for family, filename, weight in PRINT_FACES:
            faces.extend(font_faces(family, f'url({(directory / filename).as_uri()}) format("truetype")', weight))
    else:
        for font in report_fonts():
            family, filename, weight = font["family"], font["file"], font["weight"]
            encoded = base64.b64encode((root / "fonts" / filename).read_bytes()).decode()
            faces.extend(font_faces(family, f'url(data:font/woff2;base64,{encoded}) format("woff2")', weight))
    tokens = design_tokens()
    palette = ":root{" + "".join(f"--{name}:{values[0]};" for name, values in tokens["colors"].items()) + "}"
    return "".join(faces) + palette + (root / "report.css").read_text()
