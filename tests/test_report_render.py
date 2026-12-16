"""Safe report Markdown rendering for the read/print path."""
from __future__ import annotations

import unittest

from research_core.report_render import render_markdown


class ReportRenderTests(unittest.TestCase):
    def test_headings_paragraphs_and_inline_markers(self) -> None:
        html = render_markdown(
            "# Summary\n\nA **bold** claim with `code`.\n\n## Detail\nLine one\nline two"
        )
        self.assertIn("<h2>Summary</h2>", html)
        self.assertIn("<strong>bold</strong>", html)
        self.assertIn("<code>code</code>", html)
        self.assertIn("<h3>Detail</h3>", html)
        self.assertIn("<p>Line one<br>line two</p>", html)

    def test_lists_and_fenced_code(self) -> None:
        html = render_markdown(
            "- one\n- two\n\n1. first\n2. second\n\n```\n<script>x</script>\n```"
        )
        self.assertIn("<ul><li>one</li><li>two</li></ul>", html)
        self.assertIn("<ol><li>first</li><li>second</li></ol>", html)
        self.assertIn(
            "<pre><code>&lt;script&gt;x&lt;/script&gt;</code></pre>", html
        )

    def test_raw_html_is_escaped(self) -> None:
        html = render_markdown('<script>alert("x")</script> & <img src=x>')
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;script&gt;", html)

    def test_unknown_syntax_stays_literal(self) -> None:
        html = render_markdown("> blockquote\n\n| a | b |")
        self.assertIn("&gt; blockquote", html)
        self.assertIn("| a | b |", html)


if __name__ == "__main__":
    unittest.main()
