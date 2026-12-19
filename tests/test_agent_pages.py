"""The agent control centre renders real state, carries only authorised script, and
never clips.

Three kinds of assertion, because the page has three failure modes that matter:

1. **Script the browser would refuse, or script it would run uninvited.** The console
   sends a nonce-scoped CSP. The agent page's own markup must contain no script and no
   inline handler: its interactivity is real links and real form posts, so it works
   with the policy as written and without JavaScript at all. The shared shell adds the
   live client, which carries the per-response nonce; that is the *only* script in a
   delivered page, and the tests that cover it live with the shell, not here.

2. **A projection that draws outside its own box.** A perspective divide can put a
   node arbitrarily far from the centre depending on depth. `test_no_node_is_clipped
   _at_any_rotation` walks the full rotation range and asserts containment, so the
   guarantee holds for data and angles the test does not enumerate.

3. **A page that lies about capability.** A specialist whose roster entry says it
   does not use a model provider must not offer a model selector, and a task in a
   terminal state must not offer pause/resume/cancel. Both are asserted against the
   real backend rules rather than a hard-coded list in the template.
"""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from research_core.agent_control import AgentControl
from research_core.agent_pages import (
    _PAD_X,
    _PAD_Y,
    _VIEW_HEIGHT,
    _VIEW_WIDTH,
    agents_page,
)
from research_core.domain import ScopeRule
from research_core.store import Store

# Geometry is read from data attributes rather than parsed out of CSS: the numbers
# are the contract, and a style string can be reworded without changing meaning.
_NODE = re.compile(
    r'data-agent="[^"]*" data-state="[^"]*" '
    r'data-x="([\d.]+)" data-y="([\d.]+)" data-size="([\d.]+)" '
    r'data-depth="([\d.]+)"'
)
_EDGE = re.compile(
    r'data-from="([^"]+)" data-to="([^"]+)" '
    r'data-x1="([\d.-]+)" data-y1="([\d.-]+)" '
    r'data-x2="([\d.-]+)" data-y2="([\d.-]+)" '
    r'data-length="([\d.]+)"'
)
_AGENT_BLOCK = re.compile(
    r'data-agent="([^"]+)" data-state="([^"]*)"[^>]*?style="left:([\d.]+)px;'
    r'top:([\d.]+)px;width:([\d.]+)px;height:([\d.]+)px'
)


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "agents",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self._n = 0

    def _task(
        self, role: str = "EXECUTION", state: str = "QUEUED"
    ) -> dict:
        self._n += 1
        task = self.store.create_agent_task(
            self.engagement_id,
            role=role,
            task_type=f"task-{self._n}",
            task_input={},
        )
        if state != "QUEUED":
            self.store.update_agent_task(str(task["task_id"]), state=state)
        return task

    def _render(self, **kwargs) -> str:
        return agents_page(
            self.store,
            self.engagement_id,
            session_id="session",
            csrf="csrf-token",
            **kwargs,
        )


class NoScriptTests(_Base):
    def test_the_page_contains_no_script_tag(self) -> None:
        """CSP would block it, so a script tag is dead weight pretending to work."""
        page = self._render()
        self.assertNotIn("<script", page.lower())
        self.assertNotIn("</script", page.lower())

    def test_the_page_contains_no_inline_event_handler(self) -> None:
        page = self._render().lower()
        for attribute in ("onclick=", "onload=", "onmouseover=", "onsubmit="):
            self.assertNotIn(attribute, page)

    def test_the_scene_is_a_labelled_group(self) -> None:
        """Coordinates are meaningless read aloud, but the links must stay reachable."""
        page = self._render()
        self.assertIn('role="group"', page)
        self.assertIn("Agent constellation", page)

    def test_no_focusable_link_sits_inside_an_aria_hidden_element(self) -> None:
        """An aria-hidden subtree containing links is an accessibility violation."""
        page = self._render()
        hidden = re.findall(
            r'<([a-z]+)[^>]*aria-hidden="true"[^>]*>(.*?)</\1>', page, re.DOTALL
        )
        for tag, inner in hidden:
            self.assertNotIn("<a ", inner, tag)
            self.assertNotIn("<form", inner, tag)
            self.assertNotIn("<button", inner, tag)

    def test_node_links_query_encode_the_agent_identifier(self) -> None:
        """`&` in an identifier would smuggle a second query parameter."""
        from research_core.agent_pages import _constellation

        snapshots = [
            {
                "specialist_id": "A&B#c",
                "state": "IDLE",
                "model_id": "",
                "model_source": "X",
                "model_available": True,
                "advisory_only": False,
                "execution_authority": False,
                "uses_model_provider": True,
                "active_task": None,
                "queued": 0,
                "completed": 0,
                "failed": 0,
                "last_activity": "",
            }
        ]
        html = _constellation(snapshots, [], rotation=40)
        hrefs = re.findall(r'href="([^"]+)"', html)
        node = [h for h in hrefs if h.startswith("/agents?agent=")][0]
        self.assertIn("agent=A%26B%23c", node)
        self.assertEqual(node.count("agent="), 1)

    def test_each_node_announces_its_agent_and_state(self) -> None:
        self._task("RECON", "RUNNING")
        page = self._render()
        labels = re.findall(r'<a class="node[^"]*"[^>]*aria-label="([^"]+)"', page)
        self.assertEqual(len(labels), 12)
        self.assertIn("RECON, RUNNING", labels)

    def test_the_decorative_edges_are_hidden(self) -> None:
        parent = self._task("RECON", "RUNNING")
        child = self._task("HYPOTHESIS")
        self.store.add_task_dependency(str(child["task_id"]), str(parent["task_id"]))
        page = self._render()
        self.assertIn('<span aria-hidden="true"><span class="edge', page)

    def test_every_agent_node_is_a_real_link(self) -> None:
        self._task(state="RUNNING")
        page = self._render()
        links = re.findall(r'<a class="node[^"]*" href="([^"]+)"', page)
        self.assertEqual(len(links), 12)
        for href in links:
            self.assertTrue(href.startswith("/agents?agent="))


class ProjectionTests(_Base):
    def test_all_twelve_nodes_are_rendered(self) -> None:
        self.assertEqual(len(_NODE.findall(self._render())), 12)

    def test_no_node_is_clipped_at_any_rotation(self) -> None:
        """The property the earlier clipping bug violated."""
        for rotation in range(0, 360, 5):
            page = self._render(rotation=rotation)
            placed = _AGENT_BLOCK.findall(page)
            self.assertEqual(len(placed), 12, f"rotation {rotation}")
            for _, _, left, top, width, height in placed:
                left, top = float(left), float(top)
                w, h = float(width), float(height)
                self.assertGreaterEqual(left, 0, f"rotation {rotation}: clipped left")
                self.assertGreaterEqual(top, 0, f"rotation {rotation}: clipped top")
                self.assertLessEqual(
                    left + w, _VIEW_WIDTH + 0.5, f"rotation {rotation}: clipped right"
                )
                self.assertLessEqual(
                    top + h, _VIEW_HEIGHT + 0.5, f"rotation {rotation}: clipped bottom"
                )

    def test_nodes_keep_clear_of_the_reserved_label_band(self) -> None:
        """Nodes must not sit where their own labels would run off the edge."""
        for _, _, x, y, size, _ in _AGENT_BLOCK.findall(self._render(rotation=40)):
            centre_x, centre_y = float(x) + float(size) / 2, float(y) + float(size) / 2
            self.assertGreaterEqual(centre_x, _PAD_X)
            self.assertLessEqual(centre_x, _VIEW_WIDTH - _PAD_X)
            self.assertGreaterEqual(centre_y, _PAD_Y)
            self.assertLessEqual(centre_y, _VIEW_HEIGHT - _PAD_Y)

    def test_layout_is_deterministic(self) -> None:
        """A force layout would move on every reload and defeat spatial memory."""
        self.assertEqual(self._render(rotation=40), self._render(rotation=40))

    def test_rotation_changes_the_geometry(self) -> None:
        self.assertNotEqual(
            _NODE.findall(self._render(rotation=0)),
            _NODE.findall(self._render(rotation=90)),
        )

    def test_rotation_wraps_rather_than_going_out_of_range(self) -> None:
        self.assertEqual(self._render(rotation=400), self._render(rotation=40))
        self.assertEqual(self._render(rotation=-320), self._render(rotation=40))

    def test_each_drawn_edge_joins_its_two_recorded_endpoints(self) -> None:
        """The drawn segment must connect the two nodes the dependency names."""
        parent = self._task(role="RECON", state="RUNNING")
        child = self._task(role="HYPOTHESIS")
        self.store.add_task_dependency(str(child["task_id"]), str(parent["task_id"]))
        page = self._render(rotation=40)
        edges = _EDGE.findall(page)
        self.assertEqual(len(edges), 1)
        source, target, x1, y1, x2, y2, length = edges[0]
        # Node centres, derived from the same markup the browser positions.
        points = {
            name: (float(left) + float(width) / 2, float(top) + float(height) / 2)
            for name, _, left, top, width, height in _AGENT_BLOCK.findall(page)
        }
        self.assertEqual(source, "RECON")
        self.assertEqual(target, "HYPOTHESIS")
        # The recorded endpoints are the node centres, so the drawn length is the
        # distance between them.
        expected = (
            (points["HYPOTHESIS"][0] - points["RECON"][0]) ** 2
            + (points["HYPOTHESIS"][1] - points["RECON"][1]) ** 2
        ) ** 0.5
        self.assertAlmostEqual(expected, float(length), places=1)
        self.assertAlmostEqual(
            float(length),
            ((float(x2) - float(x1)) ** 2 + (float(y2) - float(y1)) ** 2) ** 0.5,
            places=1,
        )

    def test_rotation_preserves_the_selected_agent(self) -> None:
        """Rotating is a navigation; it must not discard what was being inspected."""
        page = self._render(selected="CRITIC", rotation=40)
        self.assertIn("rot=55&amp;agent=CRITIC", page)
        self.assertIn("rot=25&amp;agent=CRITIC", page)

    def test_the_refresh_toggle_preserves_the_rotation(self) -> None:
        """Each control dropped the others' state before they shared one builder."""
        page = self._render(rotation=70, refresh_seconds=5)
        links = [
            link.replace("&amp;", "&")
            for link in re.findall(r'href="(/agents\?[^"]*)"', page)
            if "agent=" not in link
        ]
        # A zero interval is written as an absent parameter, so "stop" is the link
        # with the rotation and no refresh field at all.
        stop = [link for link in links if "rot=70" in link and "refresh=" not in link]
        self.assertTrue(stop, links[:6])

    def test_rotation_preserves_auto_refresh(self) -> None:
        page = self._render(rotation=40, refresh_seconds=5)
        self.assertIn("rot=55&amp;refresh=5", page)

    def test_an_absent_refresh_stays_off(self) -> None:
        """`refresh=0` must not be clamped up to 1, which is a reload loop."""
        from research_core.web_ui import _refresh_param

        self.assertEqual(_refresh_param("0"), 0)
        self.assertEqual(_refresh_param(""), 0)
        self.assertEqual(_refresh_param("-5"), 0)
        self.assertEqual(_refresh_param("5"), 5)
        self.assertEqual(_refresh_param("999"), 60)
        self.assertEqual(_refresh_param("bogus"), 0)

    def test_rotation_accepts_negative_values_and_the_page_wraps_them(self) -> None:
        """The route must not clamp `rot`, which the page normalises modulo 360."""
        from research_core.web_ui import _int_param

        self.assertEqual(_int_param("-320", default=40), -320)
        self.assertEqual(_int_param("400", default=40), 400)
        self.assertEqual(
            self._render(rotation=-320), self._render(rotation=40)
        )
        self.assertEqual(self._render(rotation=400), self._render(rotation=40))

    def test_an_absent_refresh_produces_no_refresh_meta_tag(self) -> None:
        self.assertNotIn("http-equiv", self._render(refresh_seconds=0))

    def test_no_delegation_renders_an_explanation_not_a_broken_graph(self) -> None:
        page = self._render()
        self.assertIn("No delegation has been recorded", page)

    def test_state_pill_text_has_enough_luminance_to_read(self) -> None:
        """A dark node colour is unreadable as pill text on a dark panel.

        IDLE and DORMANT are deliberately near-black *nodes*; reusing those values
        for text produced a state that looked unlabelled in the table. Every text
        colour must clear a luminance floor, which the near-black node values do
        not and the lighter replacements do.
        """
        from research_core.agent_pages import _STATE_COLOURS, _STATE_TEXT

        def luminance(value: str) -> int:
            return sum(int(value[index : index + 2], 16) for index in (1, 3, 5))

        self.assertEqual(set(_STATE_TEXT), set(_STATE_COLOURS))
        for state, text in _STATE_TEXT.items():
            self.assertGreaterEqual(
                luminance(text), 420, f"{state} pill text is too dark to read"
            )

    def test_the_rendered_pill_uses_the_readable_text_colour(self) -> None:
        """The two states whose node colour is dark must not be used as text.

        Both states are created here explicitly: DORMANT is the default, and IDLE
        requires a terminal task, which is what makes the assertion meaningful
        rather than dependent on whichever rows happen to exist.
        """
        from research_core.agent_pages import _STATE_TEXT

        self._task(role="CRITIC", state="COMPLETED")  # CRITIC becomes IDLE
        page = self._render()
        for state in ("DORMANT", "IDLE"):
            self.assertIn(
                f"color:{_STATE_TEXT[state]};border-color",
                page[: page.index("<h2>Agents</h2>") + 4000],
                f"{state} pill did not use its readable text colour",
            )


class InjectionTests(_Base):
    """Query-string input reaches an href, so it must be encoded and escaped.

    `selected` comes straight from `?agent=`. It is interpolated into the rotate
    and refresh links. An unescaped value closes the `href` attribute and writes
    markup: the CSP blocks the resulting script, but the attacker still controls
    the document, which is an injection regardless of whether it executes.
    """

    _PAYLOADS = (
        '"><script>alert(1)</script>',
        "'><img src=x onerror=alert(1)>",
        "</a><svg/onload=alert(1)>",
        "a&b=c",
        "../../etc/passwd",
        "%00",
        "agent=EVIL&rot=0",
    )

    def test_no_payload_introduces_a_tag(self) -> None:
        """A payload that closes an attribute would produce a real element."""
        baseline = self._render(refresh_seconds=5)
        for index, payload in enumerate(self._PAYLOADS):
            page = self._render(selected=payload, refresh_seconds=5)
            self.assertNotIn("<script", page.lower(), f"payload {index}")
            self.assertNotIn("<img", page.lower(), f"payload {index}")
            self.assertNotIn("<svg", page.lower(), f"payload {index}")
            self.assertNotIn("onerror=", page.lower(), f"payload {index}")
            # No *element* the baseline lacks. Counting tags is precise where a
            # substring check is not: the stylesheet legitimately contains `">`.
            self.assertEqual(
                page.count("<a "), baseline.count("<a "), f"payload {index}"
            )
            self.assertEqual(
                page.count("</a>"), baseline.count("</a>"), f"payload {index}"
            )

    def test_a_payload_is_percent_encoded_in_every_generated_link(self) -> None:
        """Checked per link kind: one encoded link does not prove the others are.

        The refresh link and the rotate links are built by separate code paths, and
        an assertion on the page as a whole passes as long as *any* of them encodes,
        which masks a regression in the others.
        """
        encoded = "agent=%22%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E"
        page = self._render(selected='"><script>alert(1)</script>', refresh_seconds=5)
        # The stop link omits `refresh` entirely (absent means off), so classify by
        # the parameter's presence rather than by position.
        links = re.findall(r'href="(/agents\?[^"]*)"', page)
        carrying = [link for link in links if "agent=%22" in link]
        rotate_links = [l for l in carrying if "refresh=5" in l]
        stop_links = [l for l in carrying if "refresh=" not in l]
        self.assertEqual(len(rotate_links), 2, rotate_links)
        self.assertEqual(len(stop_links), 1, stop_links)
        for link in rotate_links + stop_links:
            self.assertIn(encoded, link)

    def test_an_ampersand_in_the_payload_cannot_add_a_query_parameter(self) -> None:
        """The payload must stay one field, not become `agent=x` plus `refresh=0`.

        Only the rotate and refresh links carry the payload; node links use roster
        identifiers, so the check is scoped to links that mention the payload.
        """
        for refresh in (0, 5):
            page = self._render(selected="x&refresh=0", refresh_seconds=refresh)
            carrying = [
                link
                for link in re.findall(r'href="(/agents\?[^"]*)"', page)
                if "x%26refresh" in link or "agent=x" in link
            ]
            self.assertTrue(carrying, "no link carried the payload at all")
            for link in carrying:
                self.assertIn("agent=x%26refresh%3D0", link)
                # The payload must not add a *second* refresh field. One refresh
                # field is legitimate (the link's own); two would mean the
                # payload's `&refresh=0` was interpreted.
                fields = [
                    part
                    for part in link.replace("&amp;", "&").lstrip("/agents?").split("&")
                    if part.startswith("refresh=")
                ]
                self.assertLessEqual(
                    len(fields), 1, f"payload added a refresh field: {link}"
                )

    def test_the_rendered_links_stay_within_the_attribute(self) -> None:
        """Every generated href must close with a quote immediately after it."""
        page = self._render(selected=self._PAYLOADS[0], refresh_seconds=5)
        for href in re.findall(r'href="([^"]*)"', page):
            self.assertNotIn("<", href)
            self.assertNotIn(">", href)
            self.assertNotIn('"', href)


class RA17RosterTests(_Base):
    def test_the_page_lists_all_ten_ra17_specialist_roles(self) -> None:
        page = self._render()
        self.assertIn("RA17 specialist roster", page)
        for specialist_id in (
            "RECON_SURFACE",
            "APP_UNDERSTANDING",
            "AUTH_SESSION",
            "AUTHZ_IDOR",
            "API_SECURITY",
            "BUSINESS_LOGIC",
            "FILE_HANDLING",
            "INJECTION_CLIENT",
            "MISCONFIGURATION",
            "VERIFICATION_SUPPORT",
        ):
            self.assertIn(specialist_id, page)

    def test_the_page_clarifies_pipeline_contracts_and_event_driven_advisory_state(self) -> None:
        self.store.publish_event(
            self.engagement_id,
            event_type="BLIND_SPOT_REVIEW_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=self.engagement_id,
            payload={"opportunities": 2, "advisory_only": True},
        )
        page = self._render(selected="BLIND_SPOT_RESEARCH")
        self.assertIn("Advisory research roles are event-driven", page)
        self.assertIn("Task role EVENT_DRIVEN", page)
        self.assertIn("BLIND_SPOT_RESEARCH, IDLE", page)


class CapabilityHonestyTests(_Base):
    def test_a_specialist_without_a_model_provider_offers_no_selector(self) -> None:
        """EXECUTION is declared deterministic in the roster; the UI must agree."""
        page = self._render(selected="EXECUTION")
        self.assertNotIn('name="model_id"', page)
        self.assertIn("does not use a model provider", page)

    def test_a_specialist_with_a_model_provider_offers_the_catalogue(self) -> None:
        page = self._render(selected="CRITIC")
        self.assertIn('name="model_id"', page)
        self.assertIn("<optgroup", page)

    def test_a_terminal_task_offers_no_controls(self) -> None:
        task = self._task(role="EXECUTION", state="COMPLETED")
        page = self._render(selected="EXECUTION")
        self.assertEqual(
            AgentControl(self.store).allowed_actions(
                self.store.get_agent_task(str(task["task_id"]))
            ),
            (),
        )
        self.assertNotIn('value="PAUSE"', page)
        self.assertNotIn('value="RESUME"', page)

    def test_a_running_task_offers_pause_and_cancel(self) -> None:
        self._task(role="EXECUTION", state="RUNNING")
        page = self._render(selected="EXECUTION")
        self.assertIn('value="PAUSE"', page)
        self.assertIn('value="CANCEL"', page)
        self.assertNotIn('value="RESUME"', page)

    def test_controls_carry_a_csrf_token(self) -> None:
        self._task(role="EXECUTION", state="RUNNING")
        page = self._render(selected="EXECUTION")
        self.assertIn('name="csrf" value="csrf-token"', page)

    def test_the_control_form_posts_to_the_real_action_endpoint(self) -> None:
        self._task(role="EXECUTION", state="RUNNING")
        page = self._render(selected="EXECUTION")
        self.assertIn('action="/action"', page)
        self.assertIn('name="action" value="control-task"', page)


class RefreshTests(_Base):
    def test_no_auto_refresh_by_default(self) -> None:
        self.assertNotIn('http-equiv="refresh"', self._render())

    def test_auto_refresh_emits_a_meta_refresh_and_a_stop_link(self) -> None:
        page = self._render(refresh_seconds=5)
        self.assertIn('http-equiv="refresh" content="5"', page)
        self.assertIn("stop auto-refresh", page)

    def test_auto_refresh_preserves_the_selected_agent(self) -> None:
        page = self._render(selected="CRITIC", refresh_seconds=5)
        self.assertIn("agent=CRITIC", page)


class TimelineTests(_Base):
    def test_an_agent_with_no_tasks_reports_no_activity(self) -> None:
        page = self._render(selected="HUNTING")
        self.assertIn("No recorded activity for this agent", page)
        self.assertNotIn("<tbody></tbody>", page)

    def test_real_tasks_appear_in_the_timeline(self) -> None:
        self._task(role="CRITIC", state="RUNNING")
        page = self._render(selected="CRITIC")
        self.assertIn("task-1", page)

    def test_the_panel_reports_real_counts(self) -> None:
        self._task(role="CRITIC", state="COMPLETED")
        self._task(role="CRITIC", state="FAILED")
        page = self._render(selected="CRITIC")
        self.assertIn('<div class="n">1</div><div class="k">completed</div>', page)
        self.assertIn('<div class="n">1</div><div class="k">failed</div>', page)
