"""Minimal, safe Markdown rendering for the report view and print/PDF path.

Zetsu's report bodies are generated Markdown. The dashboard previously showed
only report metadata, so a researcher had to open the stored Markdown elsewhere
to read or print a report. This renderer is deliberately tiny and escapes every
character before applying a small block/inline grammar:

* headings (``#`` to ``###``),
* fenced code blocks,
* unordered and ordered lists,
* paragraphs,
* inline bold and inline code.

No raw HTML from the report is emitted, and no external Markdown dependency is
added. Unknown syntax stays literal text.
"""
from __future__ import annotations

import html
import re

_BOLD = re.compile(r"\*\*(.+?)\*\*")
_INLINE_CODE = re.compile(r"`([^`]+)`")
_HEADING = re.compile(r"^(#{1,3})\s+(.*)$")
_UNORDERED = re.compile(r"^\s*[-*]\s+(.*)$")
_ORDERED = re.compile(r"^\s*\d+[.)]\s+(.*)$")


def _inline(text: str) -> str:
    value = html.escape(text)
    value = _INLINE_CODE.sub(r"<code>\1</code>", value)
    value = _BOLD.sub(r"<strong>\1</strong>", value)
    return value


def render_markdown(markdown: str) -> str:
    """Render a report body to escaped HTML with a minimal Markdown grammar."""
    lines = str(markdown or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    paragraph: list[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            out.append("<p>" + "<br>".join(_inline(line) for line in paragraph) + "</p>")
            paragraph.clear()

    index = 0
    while index < len(lines):
        line = lines[index]
        if line.strip().startswith("```"):
            flush_paragraph()
            index += 1
            code: list[str] = []
            while index < len(lines) and not lines[index].strip().startswith("```"):
                code.append(lines[index])
                index += 1
            index += 1  # closing fence, or end of input
            out.append(
                "<pre><code>" + html.escape("\n".join(code)) + "</code></pre>"
            )
            continue
        heading = _HEADING.match(line)
        if heading:
            flush_paragraph()
            level = min(len(heading.group(1)) + 1, 4)
            out.append(f"<h{level}>{_inline(heading.group(2).strip())}</h{level}>")
            index += 1
            continue
        if _UNORDERED.match(line):
            flush_paragraph()
            items: list[str] = []
            while index < len(lines):
                item = _UNORDERED.match(lines[index])
                if not item:
                    break
                items.append("<li>" + _inline(item.group(1).strip()) + "</li>")
                index += 1
            out.append("<ul>" + "".join(items) + "</ul>")
            continue
        if _ORDERED.match(line):
            flush_paragraph()
            items = []
            while index < len(lines):
                item = _ORDERED.match(lines[index])
                if not item:
                    break
                items.append("<li>" + _inline(item.group(1).strip()) + "</li>")
                index += 1
            out.append("<ol>" + "".join(items) + "</ol>")
            continue
        if not line.strip():
            flush_paragraph()
        else:
            paragraph.append(line.strip())
        index += 1
    flush_paragraph()
    return "\n".join(out)


__all__ = ["render_markdown"]
