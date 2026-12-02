"""The published documents link only to files that exist and to headings that exist, the Arabic and English READMEs
stay in step, and the Arabic guides keep GitHub's right-to-left layout with left-to-right code."""

import re
import subprocess  # nosec B404  # git ls-files with fixed arguments
import unicodedata
from functools import cache
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parents[2]
ARABIC = re.compile("[\u0600-\u06ff]")
MARKDOWN_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_LINK = re.compile(r"""(?:href|src)="([^"]+)\"""")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")


@cache
def _tracked() -> frozenset[str]:
    output = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout  # noqa: S607 # nosec B603 B607
    return frozenset(output.splitlines())


def _documents() -> list[Path]:
    names = sorted(name for name in _tracked() if name.endswith(".md"))
    return [ROOT / name for name in names if (ROOT / name).exists()]


def _prose(path: Path) -> list[str]:
    """The lines outside fenced code blocks."""
    lines, fenced = [], False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if not fenced:
            lines.append(line)
    return lines


def slug(heading: str) -> str:
    """GitHub's heading anchor: lower case, letters, marks, numbers, spaces, hyphens and underscores only."""
    text = re.sub(r"<[^>]+>", "", heading).strip().lower()
    text = "".join(character for character in text if character in " -_" or unicodedata.category(character)[0] in "LMN")
    return text.replace(" ", "-")


@cache
def _anchors(path: Path) -> frozenset[str]:
    seen: dict[str, int] = {}
    anchors = set()
    for line in _prose(path):
        match = HEADING.match(line)
        if not match:
            continue
        base = slug(match.group(2))
        anchors.add(base if base not in seen else f"{base}-{seen[base]}")
        seen[base] = seen.get(base, 0) + 1
    return frozenset(anchors)


def _links(path: Path) -> list[str]:
    targets = []
    for line in _prose(path):
        line = re.sub(r"(?<!`)`[^`]+`(?!`)", "", line)
        targets += MARKDOWN_LINK.findall(line) + HTML_LINK.findall(line)
    return [target for target in targets if not re.match(r"[a-z][a-z0-9+.-]*:", target)]


@pytest.mark.parametrize("path", _documents(), ids=lambda path: path.relative_to(ROOT).as_posix())
def test_relative_links_reach_tracked_files_and_existing_headings(path):
    broken = []
    for target in _links(path):
        location, _, fragment = target.partition("#")
        destination = (path.parent / unquote(location)).resolve() if location else path
        relative = destination.relative_to(ROOT).as_posix() if destination.is_relative_to(ROOT) else None
        exists = relative in _tracked() or any(name.startswith(f"{relative}/") for name in _tracked())
        missing_anchor = bool(fragment) and destination.suffix == ".md" and unquote(fragment).lower() not in _anchors(destination)
        if not exists or missing_anchor:
            broken.append(target)
    assert broken == []


def test_the_arabic_and_english_readmes_carry_the_same_badges_screenshots_and_test_counts():
    arabic, english = ((ROOT / name).read_text(encoding="utf-8") for name in ("README.md", "README.en.md"))
    for pattern in (r'src="(https://img\.shields\.io/[^"]+)"', r'src="(docs/images/[^"]+)"'):
        assert re.findall(pattern, arabic) == re.findall(pattern, english)
    sentences = (re.search(r"في المشروع .*", arabic), re.search(r"The project has .*", english))
    counts = [re.findall(r"\d{1,3}(?:,\d{3})+|\d+", sentence.group(0)) for sentence in sentences if sentence]
    assert counts[0] == counts[1] and len(counts[0]) == 6
    assert 'href="README.en.md"' in arabic and 'href="README.md"' in english


def _arabic(path: Path) -> bool:
    """A guide written in Arabic: its first heading is Arabic (README.md lays out its own header)."""
    heading = next((line for line in _prose(path) if HEADING.match(line)), "")
    return path.name != "README.md" and bool(ARABIC.search(heading))


@pytest.mark.parametrize("path", [path for path in _documents() if _arabic(path)], ids=lambda path: path.relative_to(ROOT).as_posix())
def test_arabic_documents_are_right_to_left_with_left_to_right_code(path):
    text = path.read_text(encoding="utf-8")
    assert text.startswith('<div dir="rtl">\n') and text.rstrip().endswith("</div>")
    lines = text.splitlines()
    fenced = False
    for index, line in enumerate(lines):
        if line.startswith("```"):
            if not fenced:
                previous = [item for item in lines[:index] if item.strip()][-1]
                assert previous == '<div dir="ltr">', f"line {index + 1}"
            fenced = not fenced


def test_no_document_points_at_a_root_fixtures_folder():
    assert not (ROOT / "fixtures").exists()
    for path in _documents():
        assert not re.search(r"(?<![\w/])fixtures/(import|windows)", path.read_text(encoding="utf-8")), path
