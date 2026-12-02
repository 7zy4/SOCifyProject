"""Portable typography and direction for retained investigation documents."""

import hashlib
import html
import re
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from uuid import UUID

from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.opc.packuri import PackURI
from docx.opc.part import Part
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import qn
from docx.oxml.xmlchemy import serialize_for_reading
from docx.shared import Pt
from docx.text.run import Run
from lxml import etree


def embed_report_fonts(document):
    font_table = document.part.part_related_by(RT.FONT_TABLE)
    root = parse_xml(font_table.blob)
    directory = Path(__file__).resolve().parents[1] / "static" / "fonts" / "report"
    for family, filename, style in [
        ("IBM Plex Sans Arabic", "IBMPlexSansArabic-Regular.ttf", "Regular"),
        ("IBM Plex Sans Arabic", "IBMPlexSansArabic-Bold.ttf", "Bold"),
        ("Kufam", "Kufam-Regular.ttf", "Regular"),
        ("Kufam", "Kufam-Bold.ttf", "Bold"),
    ]:
        content = bytearray((directory / filename).read_bytes())
        key = UUID(bytes=hashlib.sha256(content).digest()[:16])
        mask = key.bytes[::-1]
        for index in range(32):
            content[index] ^= mask[index % 16]
        part = Part(
            PackURI(f"/word/fonts/{filename.removesuffix('.ttf')}.odttf"),
            "application/vnd.openxmlformats-officedocument.obfuscatedFont",
            bytes(content),
            document.part.package,
        )
        relation = font_table.relate_to(part, RT.FONT)
        entry = next((item for item in root if item.get(qn("w:name")) == family), None)
        if entry is None:
            entry = OxmlElement("w:font")
            entry.set(qn("w:name"), family)
            root.append(entry)
        embedded = OxmlElement(f"w:embed{style}")
        embedded.set(qn("r:id"), relation)
        embedded.set(qn("w:fontKey"), "{" + str(key).upper() + "}")
        embedded.set(qn("w:subsetted"), "0")
        entry.append(embedded)
    font_table._blob = serialize_for_reading(root).encode("utf-8")
    for name, value in [("embedTrueTypeFonts", "1"), ("doNotEmbedSystemFonts", "0"), ("saveSubsetFonts", "0")]:
        element = OxmlElement("w:" + name)
        element.set(qn("w:val"), value)
        document.settings.element.append(element)


def set_direction(paragraph, rtl=True):
    bidi = OxmlElement("w:bidi")
    bidi.set(qn("w:val"), "1" if rtl else "0")
    paragraph._p.get_or_add_pPr().append(bidi)


def _report_run_properties(run, bold, arabic):
    run.bold = run.font.cs_bold = bold
    # One family draws both scripts, so mixed Arabic and Latin lines keep one texture.
    run.font.name = "IBM Plex Sans Arabic"
    run._r.get_or_add_rPr().get_or_add_rFonts().set(qn("w:cs"), run.font.name)
    run.font.complex_script = run.font.rtl = arabic


# Arabic, Arabic Supplement, Arabic Extended-B and -A, and the presentation forms that copied text sometimes carries.
ARABIC_SCRIPT = re.compile("[\u0600-\u06ff\u0750-\u077f\u0870-\u08ff\ufb50-\ufdff\ufe70-\ufefc]")


def is_arabic(text: str) -> bool:
    return ARABIC_SCRIPT.search(text) is not None


@lru_cache(maxsize=16)
def run_properties(bold: bool, arabic: bool, size: int | None = None):
    """A report run's w:rPr, built once per (bold, Arabic, size) through python-docx's own setters so the element order
    stays schema-valid, then copied: setting properties one by one on every run re-walked the schema order each time,
    seconds of CPU on a long report. A size sets both w:sz and w:szCs, since Word sizes Arabic runs by w:szCs."""
    run = Run(OxmlElement("w:r"), None)  # type: ignore[arg-type]  # font setters need no story parent
    _report_run_properties(run, bold, arabic)
    properties = run._r.get_or_add_rPr()
    if size:
        run.font.size = Pt(size)
        complex_size = OxmlElement("w:szCs")
        complex_size.set(qn("w:val"), str(size * 2))
        properties.get_or_add_sz().addnext(complex_size)
    return properties


@lru_cache(maxsize=16)
def run_properties_xml(bold: bool, arabic: bool, size: int | None = None) -> str:
    return etree.tostring(run_properties(bold, arabic, size), encoding="unicode").replace(f' xmlns:w="{W_NAMESPACE}"', "")


def add_report_run(paragraph, text, bold=False):
    # Imported log text may carry characters XML 1.0 cannot hold (python-docx refuses them) and Windows line ends,
    # which a run would write as two breaks.
    if text:
        text = str(text).translate(XML_UNSAFE_TABLE).replace("\r\n", "\n")
    run = paragraph.add_run(text)
    run._r.insert(0, deepcopy(run_properties(bool(bold), is_arabic(text))))
    return run


# Long reports write their table rows as WordprocessingML text parsed once per table: python-docx builds every cell,
# paragraph and run element by element, which cost several CPU seconds on a demo-sized investigation.
W_NAMESPACE = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
# Characters XML 1.0 cannot carry are shown as \uXXXX, as display() shows bidi controls, instead of failing the render.
# Tab, carriage return and line feed are valid XML and stay as they are (run_xml turns them into w:tab and w:br).
XML_UNSAFE_TABLE = {code: f"\\u{code:04x}" for code in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0xFFFE, 0xFFFF)}
# A Windows line ending (CR LF) is one break, not two.
RUN_BREAKS = re.compile(r"(\r\n|[\t\r\n])")


def xml_text(text: str) -> str:
    return html.escape(text.translate(XML_UNSAFE_TABLE), quote=False)


def twips(points: float) -> int:
    """Points as twentieths of a point, rounded as python-docx rounds its Pt lengths."""
    return round(int(points * 12700) / 635)


def run_xml(text: str, bold: bool = False, size: int | None = None) -> str:
    """One run as python-docx writes it: tabs and line breaks become w:tab and w:br, edge spaces are preserved."""
    content = []
    for piece in RUN_BREAKS.split(text):
        if piece == "\t":
            content.append("<w:tab/>")
        elif piece in ("\r\n", "\r", "\n"):
            content.append("<w:br/>")
        elif piece:
            preserve = ' xml:space="preserve"' if piece.strip() != piece else ""
            content.append(f"<w:t{preserve}>{xml_text(piece)}</w:t>")
    return f"<w:r>{run_properties_xml(bool(bold), is_arabic(text), size)}{''.join(content)}</w:r>"


def paragraph_xml(runs: str, rtl: bool, keep_next: bool | None = None, before: float | None = None, after: float | None = None) -> str:
    keep = "" if keep_next is None else ("<w:keepNext/>" if keep_next else '<w:keepNext w:val="0"/>')
    spacing = "".join(f' w:{name}="{twips(points)}"' for name, points in (("before", before), ("after", after)) if points is not None)
    return f'<w:p><w:pPr>{keep}<w:bidi w:val="{1 if rtl else 0}"/>{f"<w:spacing{spacing}/>" if spacing else ""}</w:pPr>{runs}</w:p>'


def cell_xml(width: float, paragraphs: str, span: int = 1, shade: bool = False) -> str:
    grid = f'<w:gridSpan w:val="{span}"/>' if span > 1 else ""
    fill = '<w:shd w:val="clear" w:color="auto" w:fill="F1F1F2"/>' if shade else ""
    return f'<w:tc><w:tcPr><w:tcW w:w="{twips(width)}" w:type="dxa"/>{grid}{fill}</w:tcPr>{paragraphs}</w:tc>'


def row_xml(cells: str, cant_split: bool = False, header: bool = False) -> str:
    properties = ("<w:cantSplit/>" if cant_split else "") + ("<w:tblHeader/>" if header else "")
    return f"<w:tr>{f'<w:trPr>{properties}</w:trPr>' if properties else ''}{cells}</w:tr>"


def append_rows(table, rows: list[str]) -> None:
    if rows:
        container = parse_xml(f'<w:tbl xmlns:w="{W_NAMESPACE}">' + "".join(rows) + "</w:tbl>")
        for row in list(container):
            table._tbl.append(row)


def configure_style(style, family, arabic_family, size, ink, bold=False):
    from docx.shared import Pt, RGBColor

    style.font.name, style.font.size = family, Pt(size)
    style.font.color.rgb = RGBColor.from_string(ink)
    style.font.bold = style.font.cs_bold = bold
    properties = style.element.get_or_add_rPr()
    fonts = properties.get_or_add_rFonts()
    for attribute in list(fonts.attrib):
        if attribute.lower().endswith("theme"):
            del fonts.attrib[attribute]
    fonts.set(qn("w:cs"), arabic_family)
    fonts.set(qn("w:eastAsia"), family)
    for previous in properties.findall(qn("w:szCs")):
        properties.remove(previous)
    complex_size = OxmlElement("w:szCs")
    complex_size.set(qn("w:val"), str(size * 2))
    properties.append(complex_size)
    for borders in style.element.xpath("./w:pPr/w:pBdr"):
        borders.getparent().remove(borders)
    style.paragraph_format.line_spacing = 1.3
    style.paragraph_format.space_after = Pt(8)
