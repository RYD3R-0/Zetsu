"""Program discovery: read a program page's stated scope without inventing one.

`src/research_core/program_discovery.py` was debugged against a single live program page.
Every case below is a measured failure from that run, so each test names the failure it
prevents rather than merely exercising a function.

The whole suite is synthetic: no network, no browser, no engagement text. Scope entries
are generic example hosts. A fixture that needed a real capture would be evidence, and
evidence does not belong in a test file.
"""
from __future__ import annotations

import json
import unittest

from research_core.program_discovery import (
    ProgramDiscovery,
    _is_platform,
    _looks_like_host,
    parse_rendered_page,
    unwrap_tool_text,
)


class UnwrapToolTextTests(unittest.TestCase):
    """The page text arrives inside an MCP tool result, framed in several ways."""

    def test_playwright_code_block_is_dropped_and_result_quotes_decoded(self) -> None:
        """`### Ran Playwright code` + `### Result` must yield the text, not the call.

        Prevents the first onboarding run's failure: the parser was handed the
        `page.goto(...)` expression and treated code as page content.
        """
        payload = (
            "### Ran Playwright code\n"
            "```js\n"
            "await page.goto('https://bugcrowd.com/programs/example');\n"
            "```\n"
            "### Result\n"
            '"In scope: api.example.com"'
        )
        self.assertEqual(unwrap_tool_text(payload), "In scope: api.example.com")
        self.assertNotIn("page.goto", unwrap_tool_text(payload))

    def test_result_only_json_string_is_decoded(self) -> None:
        """A bare `### Result` whose payload is a JSON-quoted string is decoded.

        Prevents JSON quote characters leaking into the page text, which made the
        first token on the page unparseable.
        """
        payload = '### Result\n"api.example.com and example.com/s/pricing are in scope"'
        self.assertEqual(
            unwrap_tool_text(payload),
            "api.example.com and example.com/s/pricing are in scope",
        )

    def test_literal_backslash_n_payload_becomes_line_structured(self) -> None:
        """A JSON string whose content is itself escaped must become real lines.

        Measured failure: the whole scope list arrived as one line of literal `\\n`
        sequences, so every heading and every token ran together and nothing matched.
        The assertion feeds the decoded text to the parser to prove the reason the
        decode exists: only line-structured text can open and close sections.
        """
        payload = (
            "### Result\n"
            '"In scope\\\\n- api.example.com\\\\n'
            'Out of scope\\\\n- legacy.example.com"'
        )
        decoded = unwrap_tool_text(payload)
        self.assertNotIn("\\n", decoded)
        self.assertEqual(
            decoded,
            "In scope\n- api.example.com\nOut of scope\n- legacy.example.com",
        )

        program = parse_rendered_page(decoded, source_url="program-page")
        self.assertEqual(program.in_scope, ["api.example.com"])
        self.assertEqual(program.out_of_scope, ["legacy.example.com"])

    def test_json_quoted_result_with_trailing_code_block_is_decoded(self) -> None:
        """A quoted result followed by the code that produced it must decode whole.

        Prevents a rendered crawl's `pages` array from being lost: Playwright returns
        the JSON result as a quoted string and then echoes the code that produced it,
        so the payload neither ends with a quote nor parses as one unit. Stripping the
        opening quote alone left literal `\\"` escapes and no decodable JSON.
        """
        payload = (
            "### Result\n"
            '"{\\"pages\\":[{\\"title\\":\\"One\\"}]}"\n'
            "### Ran Playwright code\n"
            "```js\n"
            "code\n"
            "```"
        )
        unwrapped = unwrap_tool_text(payload)
        self.assertNotIn('\\"', unwrapped)
        self.assertIn('"pages"', unwrapped)

        decoded, _end = json.JSONDecoder().raw_decode(unwrapped)
        self.assertEqual(decoded["pages"], [{"title": "One"}])

    def test_a_structured_json_result_keeps_its_escapes(self) -> None:
        """JSON escapes belong to JSON; decoding them here corrupts page text.

        A crawl result whose rendered text contains newlines arrived as valid JSON with
        `\\n` escapes. The old unconditional decode turned them into raw control
        characters, the object stopped parsing, and the crawl's pages were lost.
        """
        payload = (
            "### Result\n"
            '{"pages":[{"text":"line1\\nline2"}]}\n'
            "### Ran Playwright code\n"
            "```js\ncode\n```"
        )
        unwrapped = unwrap_tool_text(payload)
        self.assertIn(r"\n", unwrapped)
        decoded, _end = json.JSONDecoder().raw_decode(unwrapped)
        self.assertEqual(decoded["pages"][0]["text"], "line1\nline2")

    def test_framing_headings_are_dropped_content_kept(self) -> None:
        """`### Page` / `### Snapshot` are structure; what follows them is content.

        Prevents the development failure where rejecting a payload that opened with a
        framing heading discarded a complete accessibility snapshot.
        """
        payload = (
            "### Page\n"
            "In scope\n"
            "api.example.com\n"
            "### Snapshot\n"
            "Out of scope\n"
            "legacy.example.com"
        )
        self.assertEqual(
            unwrap_tool_text(payload),
            "In scope\napi.example.com\nOut of scope\nlegacy.example.com",
        )

    def test_raw_text_passes_through_unchanged(self) -> None:
        """Text that needs no unwrapping is not rewritten.

        Prevents a fix for the framed cases from corrupting the already-correct case.
        """
        raw = "In scope\napi.example.com"
        self.assertEqual(unwrap_tool_text(raw), raw)


class HostAndPlatformTests(unittest.TestCase):
    """Host-shaped tokens and platform hosts, kept apart from code identifiers."""

    def test_code_identifiers_are_not_hosts(self) -> None:
        """JS expressions and values must never be candidates for scope.

        Prevents `document.body`, `page.evaluate`, `true` and `null` -- which the
        parser was actually handed -- from being reported as target hostnames.
        """
        for token in (
            "document.body",
            "page.evaluate",
            "document.body.innertext",
            "true",
            "null",
        ):
            with self.subTest(token=token):
                self.assertFalse(_looks_like_host(token))

    def test_domain_shaped_tokens_are_hosts(self) -> None:
        """Wildcards, bare domains and path-scoped entries are host-shaped."""
        for token in ("*.example.com", "api.example.net/path", "example.test"):
            with self.subTest(token=token):
                self.assertTrue(_looks_like_host(token))

    def test_platform_hosts_are_recognised_and_a_third_party_domain_is_not(self) -> None:
        """A store listing or program directory is the platform, not the target.

        Prevents an app-store URL from being turned into web scope: testing
        `apps.apple.com` is not what a program listing an iOS app authorises.
        """
        for token in (
            "apps.apple.com/au/app/x",
            "play.google.com/store/apps",
            "bugcrowd.com",
        ):
            with self.subTest(token=token):
                self.assertTrue(_looks_like_host(token))
                self.assertTrue(_is_platform(token))

        # A real destination must survive the platform filter.
        self.assertTrue(_looks_like_host("target.example.org"))
        self.assertFalse(_is_platform("target.example.org"))


class ParsePlainTextTests(unittest.TestCase):
    """Plain rendered text: sections, entries, rate limit and safe harbour."""

    def test_scope_exclusions_rate_and_safe_harbour_are_all_read(self) -> None:
        """One small policy yields every stated fact.

        Prevents a fix for one field silently breaking another; the fields come from
        different matchers over the same page.
        """
        page = (
            "Bug Bounty: Example Program - Bugcrowd\n"
            "In scope\n"
            "api.example.com\n"
            "example.com/s/pricing\n"
            "Out of scope\n"
            "legacy.example.com\n"
            "Rate limit: 10000 requests per hour\n"
            "This program operates under a safe harbour.\n"
        )
        program = parse_rendered_page(page, source_url="program-page")

        self.assertEqual(program.in_scope, ["api.example.com", "example.com/s/pricing"])
        self.assertEqual(program.out_of_scope, ["legacy.example.com"])
        self.assertEqual(program.rate_limit_per_hour, 10000)
        self.assertTrue(program.safe_harbour)

    def test_path_scoped_entry_is_preserved_verbatim(self) -> None:
        """`example.com/s/pricing` stays a path entry, not a bare host.

        Prevents the path from being reduced to `example.com`: that would widen the
        scope from one route to the entire host.
        """
        page = "In scope\nexample.com/s/pricing\n"
        program = parse_rendered_page(page, source_url="program-page")

        self.assertEqual(program.in_scope, ["example.com/s/pricing"])
        self.assertNotIn("example.com", program.in_scope)

    def test_hostname_before_a_heading_is_unclassified(self) -> None:
        """A host outside any scope section is reported, never promoted.

        Prevents a token that merely appeared on the page from becoming a target.
        """
        page = (
            "Bug Bounty: Example Program - Bugcrowd\n"
            "stray.example.com\n"
            "In scope\n"
            "api.example.com\n"
        )
        program = parse_rendered_page(page, source_url="program-page")

        self.assertEqual(program.unclassified, ["stray.example.com"])
        self.assertEqual(program.in_scope, ["api.example.com"])
        self.assertTrue(
            any("outside a recognised scope section" in note for note in program.notes)
        )

    def test_code_identifiers_are_never_reported_as_unclassified_hosts(self) -> None:
        """Code from the page is not a host in any bucket.

        Prevents the first run's exact symptom from coming back through the
        unclassified list instead of the scope list.
        """
        page = (
            "document.body\n"
            "page.evaluate\n"
            "document.body.innertext\n"
            "page.evaluate('document.body.innerText')\n"
            "true\n"
            "null\n"
            "In scope\n"
            "api.example.com\n"
        )
        program = parse_rendered_page(page, source_url="program-page")

        self.assertEqual(program.unclassified, [])
        self.assertEqual(program.in_scope, ["api.example.com"])
        for token in (
            "document.body",
            "page.evaluate",
            "document.body.innertext",
            "true",
            "null",
        ):
            with self.subTest(token=token):
                self.assertNotIn(token, program.in_scope)
                self.assertNotIn(token, program.out_of_scope)
                self.assertNotIn(token, program.unclassified)

    def test_no_scope_section_yields_an_empty_scope_and_a_note(self) -> None:
        """A page without a scope section produces no in-scope target and says so.

        Prevents guessing a scope from a page that never stated one.
        """
        page = (
            "Bug Bounty: Example Program - Bugcrowd\n"
            "Rewards\n"
            "api.example.com\n"
        )
        program = parse_rendered_page(page, source_url="program-page")

        self.assertEqual(program.in_scope, [])
        self.assertIn("api.example.com", program.unclassified)
        self.assertTrue(
            any(
                "No in-scope targets were read from the page" in note
                for note in program.notes
            )
        )


class ParseAccessibilitySnapshotTests(unittest.TestCase):
    """The rendered page may arrive as an accessibility tree, not plain text."""

    def test_snapshot_heading_and_list_item_are_understood(self) -> None:
        """`- heading "In scope" [level=3]` opens a section; list items are entries.

        Prevents the failure where `_clean_line` removed `[level=N]` before the list
        marker and therefore never stripped the element-type label, leaving
        `heading "In scope` unmatched and every scope entry unclassified.
        """
        page = (
            "Some program page\n"
            '  - heading "In scope" [level=3]\n'
            '  - listitem: "api.example.com"\n'
            '  - listitem: "example.com/s/pricing"\n'
            '  - heading "Out of scope" [level=3]\n'
            '  - listitem: "legacy.example.com"\n'
        )
        program = parse_rendered_page(page, source_url="program-page")

        self.assertEqual(
            program.in_scope, ["api.example.com", "example.com/s/pricing"]
        )
        self.assertEqual(program.out_of_scope, ["legacy.example.com"])


class PolicyTextTests(unittest.TestCase):
    """The generated draft policy contains what was read, and nothing else."""

    @staticmethod
    def _bullets(policy: str, heading: str) -> list[str]:
        """Bullet lines under a `## heading`, stopping at the next section."""
        lines = policy.splitlines()
        start = lines.index(heading)
        stop = len(lines)
        for index in range(start + 1, len(lines)):
            if lines[index].startswith("## "):
                stop = index
                break
        return [line[2:] for line in lines[start + 1 : stop] if line.startswith("- ")]

    def _page(self, *, exclusions: bool) -> str:
        return (
            "Bug Bounty: Example Program - Bugcrowd\n"
            "stray.example.com\n"
            "In scope\n"
            "api.example.com\n"
            "example.com/s/pricing\n"
            + ("Out of scope\nlegacy.example.com\n" if exclusions else "")
            + "Rate limit: 10000 requests per hour\n"
        )

    def test_policy_lists_exactly_the_parsed_in_scope_and_states_the_rate(self) -> None:
        """The draft contains each in-scope entry exactly once and the stated rate.

        "Exactly" matters: an entry duplicated or invented in the draft would become
        an authorised target after review.
        """
        program = parse_rendered_page(
            self._page(exclusions=False), source_url="program-page"
        )
        policy = program.policy_text()

        self.assertEqual(self._bullets(policy, "## In scope"), program.in_scope)
        self.assertEqual(policy.count("- api.example.com"), 1)
        self.assertEqual(policy.count("- example.com/s/pricing"), 1)
        self.assertIn("- Rate limit: 10000 requests per hour", policy)

    def test_policy_omits_out_of_scope_section_without_exclusions(self) -> None:
        """No exclusions means no out-of-scope section, not an empty one.

        Prevents an empty section from reading as "nothing is excluded", which is a
        different claim from "the page stated no exclusions".
        """
        program = parse_rendered_page(
            self._page(exclusions=False), source_url="program-page"
        )
        policy = program.policy_text()

        self.assertNotIn("## Out of scope", policy)

    def test_policy_includes_out_of_scope_section_when_exclusions_exist(self) -> None:
        """Exclusions that were read appear under their own heading."""
        program = parse_rendered_page(
            self._page(exclusions=True), source_url="program-page"
        )
        policy = program.policy_text()

        self.assertEqual(self._bullets(policy, "## Out of scope"), program.out_of_scope)

    def test_stated_methods_headers_and_prohibitions_flow_into_reviewable_policy(self) -> None:
        page = (
            "Bug Bounty: Rules Program - Bugcrowd\n"
            "In scope\n"
            "api.example.com\n"
            "Rate limit: 120 requests per hour\n"
            "Only GET and HEAD requests are permitted.\n"
            "Required header: X-Bugcrowd\n"
            "Do not run automated scans against production.\n"
        )
        program = parse_rendered_page(page, source_url="program-page")
        self.assertEqual(program.methods_permitted, ["GET", "HEAD"])
        self.assertEqual(program.required_headers, ["X-Bugcrowd"])
        self.assertTrue(
            any("automated scans" in item for item in program.prohibitions)
        )
        self.assertTrue(
            any("automated scans" in item for item in program.testing_rules)
        )
        policy = program.policy_text()
        self.assertNotIn("conservative Zetsu default", policy)
        self.assertIn("GET and HEAD requests are permitted", policy)
        self.assertIn("Required header: X-Bugcrowd", policy)
        self.assertIn("Do not run automated scans against production.", policy)
        from research_core.program_policy import EntryKind, parse_policy

        parsed = parse_policy(policy)
        kinds = {entry.kind for entry in parsed.entries}
        self.assertIn(EntryKind.METHOD_LIMIT, kinds)
        self.assertEqual(
            {entry.value for entry in parsed.entries if entry.kind is EntryKind.METHOD_LIMIT},
            {"GET", "HEAD"},
        )
        self.assertIn(EntryKind.RATE_LIMIT, kinds)
        self.assertIn(EntryKind.REQUIRED_HEADER, kinds)
        self.assertIn(EntryKind.PROHIBITION, kinds)

    def test_policy_contains_no_hostname_that_was_not_in_scope(self) -> None:
        """A host seen on the page but not in scope never reaches the draft.

        Prevents an unclassified host from being laundered into the policy that a
        researcher then reviews and activates. The source URL is a host-free label
        here so provenance does not mask the assertion.
        """
        program = parse_rendered_page(
            self._page(exclusions=False), source_url="program-page"
        )
        policy = program.policy_text()

        for host in program.unclassified:
            with self.subTest(host=host):
                self.assertNotIn(host, policy)
        self.assertNotIn("legacy.example.com", policy)


class ProgramDiscoveryTests(unittest.TestCase):
    """The transport boundary: injected fetch, explicit failures, provenance."""

    def test_non_string_fetcher_result_raises_type_error(self) -> None:
        """A fetcher returning anything but page text fails loudly.

        Prevents `None` (or a browser result object) silently becoming an empty page
        and therefore an empty scope.
        """
        for value in (None, 42, ["text"]):

            def fetcher(url: str, value=value):
                return value

            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    ProgramDiscovery(fetcher).discover(
                        "https://bugcrowd.com/programs/example"
                    )

    def test_empty_url_raises_value_error(self) -> None:
        """An empty or blank URL is rejected before the fetcher is called."""
        discovery = ProgramDiscovery(lambda url: "In scope\napi.example.com")
        for url in ("", "   "):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    discovery.discover(url)

    def test_fetcher_kind_is_recorded_in_fetched_with(self) -> None:
        """The result says how the page was obtained, when the fetcher declares it.

        Prevents a browser-rendered result from being indistinguishable from a static
        one in the draft a researcher reviews.
        """
        seen: list[str] = []

        def browser_fetcher(url: str) -> str:
            seen.append(url)
            return "In scope\napi.example.com"

        setattr(browser_fetcher, "kind", "browser")

        program = ProgramDiscovery(browser_fetcher).discover(
            "https://bugcrowd.com/programs/example"
        )
        self.assertEqual(program.fetched_with, "browser")
        self.assertEqual(seen, ["https://bugcrowd.com/programs/example"])

    def test_fetched_with_is_unknown_without_a_declared_kind(self) -> None:
        """An undeclared transport is recorded as unknown, not guessed."""
        program = ProgramDiscovery(lambda url: "In scope\napi.example.com").discover(
            "https://bugcrowd.com/programs/example"
        )
        self.assertEqual(program.fetched_with, "unknown")


if __name__ == "__main__":
    unittest.main()
