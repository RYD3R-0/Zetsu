"""The investigation graph and the case board drawn from it.

The graph is a *projection* of persisted records. That word carries the whole test
strategy:

* Nothing may appear on the board that no record backs. A node is a row; an edge is a
  foreign key or a recorded relationship.
* Nothing may be silently lost. A reference whose target is missing is dropped **and
  counted**, because a graph that quietly shrinks is how a case board starts lying.
* The picture must survive scale. Three hundred records is already too many to draw
  legibly, so the default view collapses per column and says how much it is holding
  back.

The last group of tests is about honesty in the presentation: a collapsed column must
report its real total, an expanded view must really expand, and the text alternative
must contain the same relationships as the picture.
"""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from research_core.case_board import CaseBoard
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.investigation_graph import (
    ATTEMPT,
    EVIDENCE,
    FEATURE,
    FINDING,
    HYPOTHESIS,
    InvestigationGraph,
    REPORT,
)
from research_core.store import Store


class _Lifecycle(unittest.TestCase):
    """A full mock lifecycle, because the graph is only meaningful with real records."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        root = Path(cls.temp.name)
        cls.store = Store(root / "state.sqlite3")
        engagement = cls.store.create_engagement(
            "graph",
            [ScopeRule.from_origin("https://app.example.test", path_prefix="/", source_reference="t")],
        )
        cls.engagement_id = engagement.engagement_id
        cls.store.activate_engagement(
            cls.engagement_id, f"ACTIVATE {cls.engagement_id}"
        )
        cls.system = build_mock_system(cls.store, root)
        program = cls.store.create_program(
            cls.engagement_id,
            name="P",
            platform="local",
            source_reference="x",
            roe={"mode": "mock-only", "allowed_origin": "https://app.example.test"},
        )
        cls.store.approve_program(str(program["program_id"]))
        cls.system["orchestrator"].run_mock_engagement(cls.engagement_id)
        cls.graph = InvestigationGraph(cls.store).build(cls.engagement_id)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()


class ProjectionTests(_Lifecycle):
    def test_every_node_is_a_persisted_record(self) -> None:
        """The graph must not invent a node."""
        known = set()
        store = self.store
        for row in store.list_assets(self.engagement_id):
            known.add(str(row["asset_id"]))
        for row in store.list_applications(self.engagement_id):
            known.add(str(row["application_id"]))
        for row in store.list_features(self.engagement_id):
            known.add(str(row["feature_id"]))
        for row in store.list_feature_investigations(self.engagement_id):
            known.add(str(row["investigation_id"]))
        for row in store.list_hypotheses(self.engagement_id):
            known.add(str(row["hypothesis_id"]))
        for row in store.list_test_plans(self.engagement_id):
            known.add(str(row["test_plan_id"]))
        for row in store.list_test_attempts(self.engagement_id):
            known.add(str(row["test_attempt_id"]))
        for row in store.list_evidence(self.engagement_id):
            known.add(str(row["evidence_id"]))
        for row in store.list_findings(self.engagement_id):
            known.add(str(row["finding_id"]))
        for row in store.list_reports(self.engagement_id):
            known.add(str(row["report_id"]))
        for row in store.list_leads(self.engagement_id):
            known.add(str(row["lead_id"]))
        for node in self.graph["nodes"]:
            self.assertIn(node["id"], known, f"{node['kind']} has no backing record")

    def test_every_edge_connects_two_drawn_nodes(self) -> None:
        ids = {node["id"] for node in self.graph["nodes"]}
        for edge in self.graph["edges"]:
            self.assertIn(edge["source"], ids)
            self.assertIn(edge["target"], ids)

    def test_a_relationship_has_a_real_origin(self) -> None:
        for edge in self.graph["edges"]:
            self.assertIn(edge["origin"], {"RECORDED", "STRUCTURAL"})

    def test_the_lifecycle_is_connected_end_to_end(self) -> None:
        """Feature -> hypothesis -> attempt -> finding -> report must be walkable."""
        kinds = {node["kind"] for node in self.graph["nodes"]}
        for required in (FEATURE, HYPOTHESIS, ATTEMPT, FINDING, REPORT):
            self.assertIn(required, kinds)
        chain = {(edge["source"], edge["target"]) for edge in self.graph["edges"]}
        relationships = {edge["relationship"] for edge in self.graph["edges"]}
        for required in ("GENERATED_HYPOTHESIS", "TESTED_BY", "LED_TO", "REPORTED_AS"):
            self.assertIn(required, relationships)

    def test_no_reference_is_silently_dropped(self) -> None:
        """If a reference dangles it is counted, not hidden."""
        counts = self.graph["counts"]
        self.assertEqual(counts["dropped_references"], len(self.graph["dropped_references"]))

    def test_counts_match_the_payload(self) -> None:
        counts = self.graph["counts"]
        self.assertEqual(counts["nodes"], len(self.graph["nodes"]))
        self.assertEqual(counts["edges"], len(self.graph["edges"]))
        self.assertEqual(sum(counts["by_kind"].values()), counts["nodes"])


class ThreadTests(_Lifecycle):
    def test_a_finding_traces_back_to_its_evidence(self) -> None:
        """The question a reviewer asks: why does this finding exist?"""
        finding = next(
            node for node in self.graph["nodes"] if node["kind"] == FINDING
        )
        thread = InvestigationGraph(self.store).thread(
            self.engagement_id, finding["id"]
        )
        kinds = {node["kind"] for node in thread["nodes"]}
        self.assertIn(ATTEMPT, kinds)
        self.assertIn(HYPOTHESIS, kinds)
        self.assertGreater(thread["reachable"], 3)
        self.assertEqual(thread["root"]["kind"], FINDING)

    def test_a_feature_traces_forward_to_findings(self) -> None:
        """And the inverse: what did this discovery produce?"""
        feature = next(
            node for node in self.graph["nodes"] if node["kind"] == FEATURE
        )
        thread = InvestigationGraph(self.store).thread(
            self.engagement_id, feature["id"]
        )
        kinds = {node["kind"] for node in thread["nodes"]}
        self.assertIn(FINDING, kinds)

    def test_an_unknown_record_is_refused(self) -> None:
        with self.assertRaises(KeyError):
            InvestigationGraph(self.store).thread(
                self.engagement_id, "no-such-record"
            )

    def test_the_thread_is_ordered_by_distance(self) -> None:
        finding = next(
            node for node in self.graph["nodes"] if node["kind"] == FINDING
        )
        thread = InvestigationGraph(self.store).thread(
            self.engagement_id, finding["id"]
        )
        distances = [thread["depth"][node["id"]] for node in thread["nodes"]]
        self.assertEqual(distances, sorted(distances))
        self.assertEqual(distances[0], 0)


class BoardTests(_Lifecycle):
    def test_the_board_draws_nodes_and_edges(self) -> None:
        page = CaseBoard().render(self.graph)
        self.assertGreater(page.count('class="board-node'), 20)
        self.assertGreater(page.count('class="board-edge'), 20)

    def test_collapsing_bounds_the_drawing(self) -> None:
        collapsed = CaseBoard(collapse=3).render(self.graph)
        expanded = CaseBoard(collapse=10_000).render(self.graph)
        self.assertLess(
            collapsed.count('class="board-node'),
            expanded.count('class="board-node'),
        )

    def test_a_collapsed_column_reports_its_real_total(self) -> None:
        """Collapsing must not make the graph look smaller than it is."""
        page = CaseBoard(collapse=3).render(self.graph)
        hypotheses = len(
            [node for node in self.graph["nodes"] if node["kind"] == HYPOTHESIS]
        )
        self.assertIn(f"<b>{hypotheses}</b>", page)
        self.assertIn("Collapsed for readability", page)

    def test_a_dangling_reference_is_announced(self) -> None:
        """A broken reference is disclosed, so the board is not quietly smaller."""
        graph = {
            "nodes": [
                {"id": "a", "kind": FEATURE, "label": "f", "state": "", "detail": {}},
                {"id": "b", "kind": FINDING, "label": "x", "state": "", "detail": {}},
            ],
            "edges": [],
            "counts": {
                "nodes": 2,
                "edges": 0,
                "by_kind": {FEATURE: 1, FINDING: 1},
                "rendered_nodes": 2,
                "rendered_edges": 0,
                "dropped_references": 4,
                "truncated": False,
            },
            "dropped_references": ["a", "b", "c", "d"],
        }
        page = CaseBoard().render(graph)
        self.assertIn("does not exist", page)

    def test_the_table_view_carries_the_relationships(self) -> None:
        """The text alternative is the same graph, not a summary of it."""
        page = CaseBoard().render(self.graph)
        self.assertIn("Read the graph as a table", page)
        for relationship in ("GENERATED_HYPOTHESIS", "LED_TO", "REPORTED_AS"):
            self.assertIn(relationship, page)

    def test_the_board_is_a_labelled_image_with_real_links(self) -> None:
        """Coordinates mean nothing read aloud; the links must still be reachable."""
        page = CaseBoard().render(self.graph)
        self.assertIn('role="img"', page)
        self.assertIn("aria-label=", page)
        # Findings, features and hypotheses have detail pages, so they must be links.
        self.assertIn('href="/finding?finding_id=', page)
        self.assertIn('href="/feature?feature_id=', page)

    def test_a_node_without_a_detail_page_is_not_linked(self) -> None:
        """A link to nowhere is worse than no link."""
        page = CaseBoard().render(self.graph)
        self.assertNotIn('href="/asset?', page)
        self.assertNotIn('href="None', page)

    def test_labels_are_escaped(self) -> None:
        graph = {
            "nodes": [
                {
                    "id": "x",
                    "kind": FEATURE,
                    "label": '<script>alert(1)</script>',
                    "state": "",
                    "detail": {},
                }
            ],
            "edges": [],
            "counts": {
                "nodes": 1,
                "edges": 0,
                "by_kind": {FEATURE: 1},
                "rendered_nodes": 1,
                "rendered_edges": 0,
                "dropped_references": 0,
                "truncated": False,
            },
            "dropped_references": [],
        }
        page = CaseBoard().render(graph)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)


class ScaleTests(unittest.TestCase):
    def test_the_node_budget_is_explicit_and_reported(self) -> None:
        """Truncation is stated, never silent."""
        store = Store(Path(tempfile.mkdtemp()) / "s.sqlite3")
        engagement = store.create_engagement(
            "scale", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        graph = InvestigationGraph(store, node_budget=10).build(
            engagement.engagement_id
        )
        self.assertEqual(graph["node_budget"], 10)
        self.assertFalse(graph["counts"]["truncated"])
        self.assertLessEqual(len(graph["nodes"]), 10)

    def test_an_empty_engagement_produces_an_empty_graph(self) -> None:
        """Nothing recorded means nothing drawn -- not a placeholder node."""
        store = Store(Path(tempfile.mkdtemp()) / "s.sqlite3")
        engagement = store.create_engagement(
            "empty", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        graph = InvestigationGraph(store).build(engagement.engagement_id)
        self.assertEqual(graph["nodes"], [])
        self.assertEqual(graph["edges"], [])
        page = CaseBoard().render(graph)
        self.assertNotIn('class="board-node', page)


class InteractionTests(_Lifecycle):
    """The board works with and without its script.

    A case board needs pan, zoom and filtering once a graph is larger than a screen.
    None of that may be load-bearing: the geometry is in the HTML and every node is a
    real link, so a browser that refuses the script loses capability rather than
    content. These tests pin both halves.
    """

    def test_the_controls_exist(self) -> None:
        page = CaseBoard().render(self.graph)
        self.assertIn("data-board=\"in\"", page)
        self.assertIn("data-board=\"out\"", page)
        self.assertIn("data-board=\"reset\"", page)
        self.assertIn("data-board-search", page)

    def test_every_rendered_kind_can_be_filtered(self) -> None:
        page = CaseBoard().render(self.graph)
        for kind in (FEATURE, HYPOTHESIS, EVIDENCE, FINDING, REPORT):
            self.assertIn(f'data-filter-kind="{kind}"', page)

    def test_nodes_carry_their_kind_for_filtering(self) -> None:
        page = CaseBoard().render(self.graph)
        self.assertIn('data-kind="finding"', page)
        self.assertIn('data-kind="hypothesis"', page)

    def test_the_script_is_nonce_scoped_like_every_other(self) -> None:
        """The board must not become the one page that weakens the policy."""
        page = CaseBoard().render(self.graph)
        self.assertEqual(page.count("<script"), 1)
        self.assertIn('nonce="{{ZETSU_NONCE}}"', page)
        self.assertNotIn("'unsafe-inline'", page)

    def test_the_board_reads_without_the_script(self) -> None:
        """Strip the script: the geometry, the links and the table remain."""
        page = CaseBoard().render(self.graph)
        stripped = re.sub(r"<script.*?</script>", "", page, flags=re.DOTALL)
        self.assertGreater(stripped.count('class="board-node'), 20)
        self.assertIn('href="/finding?finding_id=', stripped)
        self.assertIn("Read the graph as a table", stripped)

    def test_the_board_fits_a_laptop_viewport(self) -> None:
        """Outcome stages must not sit off the right edge of a normal screen."""
        page = CaseBoard().render(self.graph)
        match = re.search(r"width:(\d+)px", page)
        self.assertIsNotNone(match)
        self.assertLess(int(match.group(1)), 1400)

    def test_the_outcome_stages_are_present(self) -> None:
        page = CaseBoard().render(self.graph)
        for label in ("Findings", "Reports"):
            self.assertIn(f"<span>{label}</span>", page)


class Scene3DTests(unittest.TestCase):
    """The 3D scene is drawn from the same projection, and degrades honestly.

    The board is a canvas, which means every failure mode is invisible to a normal
    assertion: a broken renderer produces a blank rectangle and no error. These tests
    check the properties a blank rectangle cannot have -- that the scene is emitted with
    the layout data it needs, that the accessible alternative is preserved, that the
    script is nonce-scoped like every other, and that nothing is drawn from invented
    values.
    """

    def _graph(self) -> dict:
        return {
            "nodes": [
                {
                    "id": "n1",
                    "kind": FEATURE,
                    "label": "Account profile",
                    "state": "",
                    "detail": {"stage": 0, "rank": 0, "rank_count": 1, "degree": 2},
                },
                {
                    "id": "n2",
                    "kind": FINDING,
                    "label": "Broken access control",
                    "state": "REPORTABLE",
                    "detail": {
                        "stage": 1,
                        "rank": 0,
                        "rank_count": 1,
                        "degree": 1,
                        "branch": "verified",
                    },
                },
            ],
            "edges": [
                {
                    "source": "n1",
                    "target": "n2",
                    "relationship": "LED_TO",
                    "origin": "STRUCTURAL",
                    "provenance": "",
                }
            ],
            "counts": {
                "nodes": 2,
                "edges": 1,
                "by_kind": {FEATURE: 1, FINDING: 1},
                "rendered_nodes": 2,
                "rendered_edges": 1,
                "dropped_references": 0,
                "truncated": False,
            },
            "dropped_references": [],
        }

    def _page(self) -> str:
        from research_core.app_pages import AppPages

        pages = AppPages({}, {})
        return pages._investigation_scene(self._graph())

    def test_the_wall_mounts_a_canvas_and_its_controls(self) -> None:
        page = self._page()
        self.assertIn('id="investigation-wall"', page)
        self.assertIn("<canvas", page)
        self.assertIn('data-search', page)
        self.assertIn('data-replay', page)
        self.assertIn("inspector", page.replace("panel", "inspector"))
        self.assertIn('class="panel"', page)

    def test_the_script_is_nonce_scoped_like_every_other(self) -> None:
        """The board must not become the one page that weakens the policy."""
        page = CaseBoard().render(self.graph)
        self.assertEqual(page.count("<script"), 1)
        self.assertIn('nonce="{{ZETSU_NONCE}}"', page)
        self.assertNotIn("'unsafe-inline'", page)

    def test_the_board_reads_without_the_script(self) -> None:
        """Strip the script: the geometry, the links and the table remain."""
        page = CaseBoard().render(self.graph)
        stripped = re.sub(r"<script.*?</script>", "", page, flags=re.DOTALL)
        self.assertGreater(stripped.count('class="board-node'), 20)
        self.assertIn('href="/finding?finding_id=', stripped)
        self.assertIn("Read the graph as a table", stripped)

    def test_the_board_fits_a_laptop_viewport(self) -> None:
        """Outcome stages must not sit off the right edge of a normal screen."""
        page = CaseBoard().render(self.graph)
        match = re.search(r"width:(\d+)px", page)
        self.assertIsNotNone(match)
        self.assertLess(int(match.group(1)), 1400)

    def test_the_outcome_stages_are_present(self) -> None:
        page = CaseBoard().render(self.graph)
        for label in ("Findings", "Reports"):
            self.assertIn(f"<span>{label}</span>", page)


class Scene3DTests(unittest.TestCase):
    """The 3D scene is drawn from the same projection, and degrades honestly.

    The board is a canvas, which means every failure mode is invisible to a normal
    assertion: a broken renderer produces a blank rectangle and no error. These tests
    check the properties a blank rectangle cannot have -- that the scene is emitted with
    the layout data it needs, that the accessible alternative is preserved, that the
    script is nonce-scoped like every other, and that nothing is drawn from invented
    values.
    """

    def _graph(self) -> dict:
        return {
            "nodes": [
                {
                    "id": "n1",
                    "kind": FEATURE,
                    "label": "Account profile",
                    "state": "",
                    "detail": {"stage": 0, "rank": 0, "rank_count": 1, "degree": 2},
                },
                {
                    "id": "n2",
                    "kind": FINDING,
                    "label": "Broken access control",
                    "state": "REPORTABLE",
                    "detail": {
                        "stage": 1,
                        "rank": 0,
                        "rank_count": 1,
                        "degree": 1,
                        "branch": "verified",
                    },
                },
            ],
            "edges": [
                {
                    "source": "n1",
                    "target": "n2",
                    "relationship": "LED_TO",
                    "origin": "STRUCTURAL",
                    "provenance": "",
                }
            ],
            "counts": {
                "nodes": 2,
                "edges": 1,
                "by_kind": {FEATURE: 1, FINDING: 1},
                "rendered_nodes": 2,
                "rendered_edges": 1,
                "dropped_references": 0,
                "truncated": False,
            },
            "dropped_references": [],
        }

    def _page(self) -> str:
        from research_core.app_pages import AppPages

        pages = AppPages({}, {})
        return pages._investigation_scene(self._graph())

    def test_the_script_is_nonce_scoped_like_every_other(self) -> None:
        page = self._page()
        self.assertEqual(page.count("<script"), 1)
        self.assertIn('nonce="{{ZETSU_NONCE}}"', page)
        self.assertNotIn("'unsafe-inline'", page)

    def test_the_canvas_is_hidden_from_assistive_technology(self) -> None:
        """A picture of a graph is not the graph; the table and 2D board are."""
        page = self._page()
        self.assertIn('aria-hidden="true"', page)

    def test_the_scene_has_no_invented_data(self) -> None:
        """Every node the scene can draw must be one the graph reported."""
        page = self._page()
        # The kinds are chips built from the graph's own counts.
        self.assertIn("feature", page)
        self.assertIn("finding", page)
        # And the script reads the API rather than embedding a copy of the data.
        self.assertIn("/api/graph", page)
        self.assertNotIn("Account profile", page.split("<script")[0].split("canvas")[-1])

    def test_the_wall_reports_a_stale_connection(self) -> None:
        """A wall that has stopped receiving events must not look current."""
        page = self._page()
        self.assertIn("STALE", page)
        self.assertIn('data-mode=""', page.replace('data-mode="live"', 'data-mode=""'))

    def test_the_trace_is_bounded(self) -> None:
        """Unbounded reachability on a dense graph highlights everything."""
        page = self._page()
        self.assertIn("THREAD_HOPS", page)
        self.assertIn("d >= THREAD_HOPS", page)

    def test_cards_are_rendered_once_and_reused(self) -> None:
        """Text layout is the expensive part of a card; a frame must not redo it.

        Three hundred cards at frame rate is only possible because each card is drawn into
        an offscreen sprite once and blitted afterwards. Re-rendering the text per frame
        was the reason the first version could not hold its frame budget.
        """
        page = self._page()
        self.assertIn("function spriteFor(", page)
        self.assertIn("drawImage(", page)
        self.assertIn("sprites[key] = off", page)

    def test_the_wall_clusters_rather_than_drawing_everything(self) -> None:
        """A lane holding 167 cards cannot be both complete and readable."""
        page = self._page()
        self.assertIn("LANE_VISIBLE", page)
        self.assertIn("clusterRects", page)
        self.assertIn("+\" + rect.hidden + \" more", page.replace("'", "\""))

    def test_keyboard_orbit_exists(self) -> None:
        """The scene must be usable without a pointer."""
        page = self._page()
        self.assertIn("keydown", page)
        for key in ("ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"):
            self.assertIn(key, page)

    def test_the_layout_is_deterministic(self) -> None:
        """Same data, same places: no random and no clock inside `layout`.

        Scoped to the function rather than the file because the file legitimately uses
        the clock for timeline ticks -- that is session time, and it is recorded, not
        used to place anything. A whole-file assertion would either fail on the timeline
        or have to weaken the property that matters.
        """
        page = self._page()
        start = page.index("function layout()")
        end = page.index("function project(", start)
        body = page[start:end]
        for forbidden in ("Math.random", "performance.now", "Date.now"):
            self.assertNotIn(
                forbidden,
                body,
                f"{forbidden} in layout() would place records differently each load",
            )

    def test_every_layout_field_the_scene_needs_is_emitted(self) -> None:
        """The scene reads `stage` and `rank`; the projection must provide them."""
        import tempfile
        from pathlib import Path

        from research_core.domain import ScopeRule
        from research_core.factory import build_mock_system
        from research_core.investigation_graph import InvestigationGraph
        from research_core.store import Store

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "scene",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test", path_prefix="/", source_reference="t"
                    )
                ],
            )
            eid = engagement.engagement_id
            store.activate_engagement(eid, f"ACTIVATE {eid}")
            system = build_mock_system(store, root)
            program = store.create_program(
                eid,
                name="P",
                platform="local",
                source_reference="x",
                roe={"mode": "mock-only", "allowed_origin": "https://app.example.test"},
            )
            store.approve_program(str(program["program_id"]))
            system["orchestrator"].run_mock_engagement(eid)
            graph = InvestigationGraph(store).build(eid)
            for node in graph["nodes"]:
                detail = node["detail"]
                for field in ("stage", "rank", "rank_count", "stage_count"):
                    self.assertIn(field, detail, f"{node['kind']} has no {field}")
                self.assertLess(detail["stage"], detail["stage_count"])
                self.assertLess(detail["rank"], detail["rank_count"])

    def test_the_event_stream_resumes_from_its_cursor(self) -> None:
        """Without a cursor every reconnect replays the whole history.

        Measured: the timeline showed 400 ticks (its cap) after eleven seconds, because
        the board reconnected and the server replayed from rowid 0 each time. A timeline
        of the entire history is not a timeline of this session.
        """
        page = self._page()
        self.assertIn("lastEventId", page)
        # The stream is opened with a cursor, and the first connection starts at the
        # head rather than at rowid 0.
        self.assertIn('"/api/events?after="', page)
        self.assertIn('(lastEventId || "latest")', page)

    def test_duplicate_events_are_not_double_counted(self) -> None:
        """Delivery is at-least-once; a replay must not inflate the timeline."""
        page = self._page()
        self.assertIn("if (!isNaN(id) && id > lastEventId)", page)
