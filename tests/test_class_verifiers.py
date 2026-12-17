"""Ten class verifiers, and the false positives each must refuse.

Every verifier here answers a question whose answer is not knowable in advance, and
each has a tempting wrong answer that a weaker check would accept:

| Class | The tempting wrong answer |
|---|---|
| SSTI | "49 appears in the page" -- it might be unrelated |
| Path traversal | "the request returned 200" -- error pages do that |
| Open redirect | "a Location header exists" -- same-origin redirects are normal |
| CORS | "the origin was allowed" -- without credentials it exposes nothing |
| Security headers | "a header is missing" -- only matters for a document |
| Host header | "the host was reflected" -- reflection is not control of a sink |
| HTML injection | "the marker appears" -- escaped markup is safe |
| NoSQL | "the response changed" -- only an operator differential means anything |
| SSRF | "the response mentions an internal host" -- that may be an echo |
| XXE | "a DOCTYPE was accepted" -- parsing is not resolution |

The last section of each test file is the negative case, because a verifier that only
ever says VULNERABLE is worse than none: it produces findings a researcher cannot
trust.
"""
from __future__ import annotations

import unittest

from research_core.class_verifiers import (
    INCONCLUSIVE,
    NOT_VULNERABLE,
    VERIFIERS,
    VULNERABLE,
    has_verifier,
    verify,
)


def _record(url: str, *, status: int = 200, headers: dict | None = None,
            body: str = "", method: str = "GET") -> dict:
    return {
        "valid": True,
        "role": "baseline",
        "_payload": {
            "request": {"url": url, "method": method, "headers": {}},
            "response": {
                "status": status,
                "headers": dict(headers or {}),
                "body": body,
            },
        },
    }


def _mapping(**roles: list[dict]) -> dict:
    base = {
        "baseline": [],
        "alternate": [],
        "control": [],
        "mapped": [],
        "coverage_complete": True,
        "invalid_count": 0,
    }
    base.update(roles)
    return base


class RegistryTests(unittest.TestCase):
    def test_every_registered_verifier_fails_closed_on_no_evidence(self) -> None:
        """A verifier with nothing to read must not confirm anything."""
        for subclass in VERIFIERS:
            with self.subTest(subclass=subclass):
                verdict = verify(subclass, {"dimensions": {}}, {})
                self.assertIsNotNone(verdict)
                self.assertEqual(verdict.verdict, INCONCLUSIVE)
                self.assertFalse(verdict.confirms)

    def test_an_unregistered_class_returns_none(self) -> None:
        """None is what keeps the generic evidence path unchanged.

        This used AZ-01 as its example until AZ-01 gained a verifier, at which point it
        was asserting that a registered class had none. Every taxonomy subclass now has
        one, so the property is exercised with an id the registry cannot contain.
        """
        self.assertIsNone(verify("ZZ-99", {"dimensions": {}}, {}))

    def test_has_verifier_agrees_with_the_registry(self) -> None:
        """The predicate must agree with the registry in both directions.

        `has_verifier("AZ-01") is False` was true when the assertion was written and
        false once AZ-01 gained one. Asserting a specific *absent* class pins the
        coverage of the day; asserting agreement holds as coverage grows.
        """
        for subclass in VERIFIERS:
            self.assertTrue(has_verifier(subclass))
        self.assertFalse(has_verifier("ZZ-99"))
        self.assertFalse(has_verifier(""))


class SstiTests(unittest.TestCase):
    def _scope(self, marker: str = "{{7*7}}") -> dict:
        return {"dimensions": {"synthetic_payload": marker}}

    def test_an_evaluated_expression_is_vulnerable(self) -> None:
        verdict = verify(
            "INJ-07",
            self._scope(),
            _mapping(baseline=[_record("https://a.test/?q=%7B%7B7*7%7D%7D",
                                       body="<p>49</p>")]),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_reflected_expression_is_not_vulnerable(self) -> None:
        verdict = verify(
            "INJ-07",
            self._scope(),
            _mapping(baseline=[_record("https://a.test/?q=x", body="<p>{{7*7}}</p>")]),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_49_without_the_expression_is_not_attributable(self) -> None:
        """A page that happens to contain 49 must not be called vulnerable."""
        verdict = verify(
            "INJ-07",
            self._scope(),
            _mapping(baseline=[_record("https://a.test/", body="<p>49 results</p>")]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_a_baseline_49_makes_the_evaluation_unattributable(self) -> None:
        verdict = verify(
            "INJ-07",
            self._scope(),
            _mapping(
                baseline=[
                    _record("https://a.test/?q=x", body="<p>49 results</p>"),
                    _record(
                        "https://a.test/?q=%7B%7B7*7%7D%7D",
                        body="<p>49</p>",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_a_claim_without_an_expression_is_inconclusive(self) -> None:
        verdict = verify("INJ-07", {"dimensions": {}}, _mapping(baseline=[_record("https://a.test/")]))
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class TraversalTests(unittest.TestCase):
    def test_passwd_content_is_vulnerable(self) -> None:
        verdict = verify(
            "SRF-03",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/?file=../../../../etc/passwd",
                        body="root:x:0:0:root:/root:/bin/bash\n",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_200_with_an_error_page_is_not_vulnerable(self) -> None:
        """The tempting wrong answer: status alone proves nothing."""
        verdict = verify(
            "SRF-03",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/?file=../../etc/passwd",
                        body="<html><h1>Not found</h1></html>",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_no_traversal_sequence_is_inconclusive(self) -> None:
        verdict = verify(
            "SRF-03",
            {"dimensions": {}},
            _mapping(baseline=[_record("https://a.test/?file=report.pdf", body="ok")]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class RedirectTests(unittest.TestCase):
    def test_a_cross_origin_location_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-04",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/go?to=https://evil.example/",
                        status=302,
                        headers={"location": "https://evil.example/"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_same_origin_redirect_is_not_vulnerable(self) -> None:
        verdict = verify(
            "BRW-04",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/go",
                        status=302,
                        headers={"location": "/dashboard"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_no_redirect_is_inconclusive(self) -> None:
        verdict = verify(
            "BRW-04", {"dimensions": {}}, _mapping(baseline=[_record("https://a.test/")])
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class CorsTests(unittest.TestCase):
    def _with_origin(self, origin: str) -> dict:
        record = _record(
            "https://a.test/api",
            headers={
                "access-control-allow-origin": origin,
                "access-control-allow-credentials": "true",
            },
        )
        record["_payload"]["request"]["headers"] = {"Origin": "https://evil.example"}
        return record

    def test_a_reflected_origin_with_credentials_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-02",
            {"dimensions": {}},
            _mapping(baseline=[self._with_origin("https://evil.example")]),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_wildcard_without_credentials_is_not_vulnerable(self) -> None:
        """A wildcard origin cannot read authenticated data, so it is not the finding.

        The record deliberately omits Access-Control-Allow-Credentials: with it set,
        a wildcard is also blocked by browsers, but including it here would let the
        test pass even if the credentials check were removed.
        """
        record = _record(
            "https://a.test/api",
            headers={"access-control-allow-origin": "*"},
        )
        record["_payload"]["request"]["headers"] = {"Origin": "https://evil.example"}
        verdict = verify("BRW-02", {"dimensions": {}}, _mapping(baseline=[record]))
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_reflected_origin_without_credentials_is_not_vulnerable(self) -> None:
        """Echoing one origin without credentials is far weaker than the finding."""
        record = _record(
            "https://a.test/api",
            headers={"access-control-allow-origin": "https://evil.example"},
        )
        record["_payload"]["request"]["headers"] = {"Origin": "https://evil.example"}
        verdict = verify("BRW-02", {"dimensions": {}}, _mapping(baseline=[record]))
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_no_origin_header_is_inconclusive(self) -> None:
        verdict = verify(
            "BRW-02", {"dimensions": {}}, _mapping(baseline=[_record("https://a.test/")])
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class SecurityHeaderTests(unittest.TestCase):
    def test_a_document_missing_headers_is_vulnerable(self) -> None:
        verdict = verify(
            "MIS-04",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/",
                        headers={"content-type": "text/html"},
                        body="<html><body>x</body></html>",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_json_api_is_not_vulnerable(self) -> None:
        """Reporting missing browser headers on a JSON API is noise, not a finding."""
        verdict = verify(
            "MIS-04",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/api",
                        headers={"content-type": "application/json"},
                        body='{"ok": true}',
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_document_with_all_headers_is_not_vulnerable(self) -> None:
        verdict = verify(
            "MIS-04",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/",
                        headers={
                            "content-type": "text/html",
                            "content-security-policy": "default-src 'self'",
                            "x-content-type-options": "nosniff",
                            "x-frame-options": "DENY",
                            "strict-transport-security": "max-age=31536000",
                        },
                        body="<html></html>",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)


class HostHeaderTests(unittest.TestCase):
    def _record_with_host(self, host: str, **response) -> dict:
        record = _record("https://a.test/reset", **response)
        record["_payload"]["request"]["headers"] = {"Host": host}
        return record

    def test_a_forged_host_in_a_location_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-06",
            {"dimensions": {"synthetic_payload": "evil.example"}},
            _mapping(
                baseline=[
                    self._record_with_host(
                        "evil.example",
                        status=302,
                        headers={"location": "https://evil.example/reset?t=1"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_forged_host_in_a_generated_link_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-06",
            {"dimensions": {"synthetic_payload": "evil.example"}},
            _mapping(
                baseline=[
                    self._record_with_host(
                        "evil.example",
                        body='<a href="https://evil.example/reset?token=x">reset</a>',
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_reflection_without_a_sink_is_not_vulnerable(self) -> None:
        """Reflection alone is not control of a security-relevant sink."""
        verdict = verify(
            "BRW-06",
            {"dimensions": {"synthetic_payload": "evil.example"}},
            _mapping(
                baseline=[
                    self._record_with_host("evil.example", body="<p>evil.example</p>")
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_no_forged_host_is_inconclusive(self) -> None:
        verdict = verify(
            "BRW-06",
            {"dimensions": {"synthetic_payload": "evil.example"}},
            _mapping(baseline=[_record("https://a.test/")]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class HtmlInjectionTests(unittest.TestCase):
    def test_unescaped_markup_is_vulnerable(self) -> None:
        verdict = verify(
            "INJ-09",
            {"dimensions": {"synthetic_payload": "<b>zetsu</b>"}},
            _mapping(baseline=[_record("https://a.test/?q=x", body="<div><b>zetsu</b></div>")]),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_escaped_markup_is_not_vulnerable(self) -> None:
        verdict = verify(
            "INJ-09",
            {"dimensions": {"synthetic_payload": "<b>zetsu</b>"}},
            _mapping(
                baseline=[
                    _record("https://a.test/?q=x", body="<div>&lt;b&gt;zetsu&lt;/b&gt;</div>")
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)


class NosqlTests(unittest.TestCase):
    def test_an_operator_differential_is_vulnerable(self) -> None:
        veredict = verify(
            "INJ-05",
            {"dimensions": {}},
            _mapping(
                baseline=[_record('https://a.test/?u={"$ne": null}', body="a long body with many rows")],
                alternate=[_record('https://a.test/?u={"$eq": "__nope__"}', body="short")],
            ),
        )
        self.assertEqual(veredict.verdict, VULNERABLE)

    def test_identical_operator_results_are_not_vulnerable(self) -> None:
        verdict = verify(
            "INJ-05",
            {"dimensions": {}},
            _mapping(
                baseline=[_record('https://a.test/?u={"$ne": null}', body="same")],
                alternate=[_record('https://a.test/?u={"$eq": "__nope__"}', body="same")],
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_projected_body_lengths_drive_the_differential(self) -> None:
        true_record = _record("https://a.test/?q[$ne]=1", body="")
        true_record["_payload"]["response"]["body_length"] = 120
        false_record = _record("https://a.test/?q[$eq]=__nope__", body="")
        false_record["_payload"]["response"]["body_length"] = 40
        verdict = verify(
            "INJ-05",
            {"dimensions": {}},
            _mapping(baseline=[true_record], alternate=[false_record]),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_projected_equal_body_lengths_are_not_vulnerable(self) -> None:
        true_record = _record("https://a.test/?q[$ne]=1", body="")
        true_record["_payload"]["response"]["body_length"] = 40
        false_record = _record("https://a.test/?q[$eq]=__nope__", body="")
        false_record["_payload"]["response"]["body_length"] = 40
        verdict = verify(
            "INJ-05",
            {"dimensions": {}},
            _mapping(baseline=[true_record], alternate=[false_record]),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_smaller_true_response_is_not_vulnerable(self) -> None:
        true_record = _record("https://a.test/?q[$ne]=1", body="")
        true_record["_payload"]["response"]["body_length"] = 40
        false_record = _record("https://a.test/?q[$eq]=1", body="")
        false_record["_payload"]["response"]["body_length"] = 120
        verdict = verify(
            "INJ-05",
            {"dimensions": {}},
            _mapping(baseline=[true_record], alternate=[false_record]),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_failed_operator_response_is_inconclusive(self) -> None:
        true_record = _record("https://a.test/?q[$ne]=1", body="", status=500)
        false_record = _record("https://a.test/?q[$eq]=1", body="small")
        verdict = verify(
            "INJ-05",
            {"dimensions": {}},
            _mapping(baseline=[true_record], alternate=[false_record]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class SsrfTests(unittest.TestCase):
    def test_a_recorded_callback_is_vulnerable(self) -> None:
        verdict = verify(
            "SRF-01",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/fetch?url=http://169.254.169.254/",
                        headers={"x-zetsu-callback-observed": "true"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_correlated_oast_callback_evidence_record_is_vulnerable(self) -> None:
        verdict = verify(
            "SRF-01",
            {"dimensions": {}},
            {
                **_mapping(
                    baseline=[_record("https://a.test/fetch?url=http://127.0.0.1/oast/t")],
                ),
                "oast_callbacks": [
                    {"callback_id": "cb-1", "token_id": "tok-1", "valid": True}
                ],
            },
        )
        self.assertEqual(verdict.verdict, VULNERABLE)
        self.assertEqual(verdict.detail.get("callback_id"), "cb-1")

    def test_an_echoed_internal_url_is_not_evidence(self) -> None:
        """The application may simply have printed the input back."""
        verdict = verify(
            "SRF-01",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    _record(
                        "https://a.test/fetch?url=http://169.254.169.254/",
                        body="<p>http://169.254.169.254/</p>",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class XxeTests(unittest.TestCase):
    def test_an_entity_resolving_to_a_file_is_vulnerable(self) -> None:
        record = _record("https://a.test/parse", body="root:x:0:0:root:/root:/bin/bash")
        record["_payload"]["request"]["body"] = (
            '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
            "<r>&e;</r>"
        )
        verdict = verify("SRF-02", {"dimensions": {}}, _mapping(baseline=[record]))
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_doctype_without_resolution_is_not_vulnerable(self) -> None:
        record = _record("https://a.test/parse", body='{"ok": true}')
        record["_payload"]["request"]["body"] = (
            '<!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]><r>&e;</r>'
        )
        verdict = verify("SRF-02", {"dimensions": {}}, _mapping(baseline=[record]))
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_no_entity_is_inconclusive(self) -> None:
        verdict = verify(
            "SRF-02",
            {"dimensions": {}},
            _mapping(baseline=[_record("https://a.test/parse", body="{}")]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_an_xxe_oast_callback_confirms_only_when_an_entity_was_sent(self) -> None:
        record = _record("https://a.test/parse", body="{}")
        record["_payload"]["request"]["body"] = (
            '<!DOCTYPE r [<!ENTITY e SYSTEM "http://127.0.0.1/oast/t">]><r>&e;</r>'
        )
        mapping = {
            **_mapping(baseline=[record]),
            "oast_callbacks": [
                {"callback_id": "cb-xxe", "token_id": "tok-xxe", "valid": True}
            ],
        }
        verdict = verify("SRF-02", {"dimensions": {}}, mapping)
        self.assertEqual(verdict.verdict, VULNERABLE)
        self.assertEqual(verdict.detail.get("callback_id"), "cb-xxe")

        no_entity = _record("https://a.test/parse", body="{}")
        mapping_without_entity = {
            **_mapping(baseline=[no_entity]),
            "oast_callbacks": [
                {"callback_id": "cb-xxe", "token_id": "tok-xxe", "valid": True}
            ],
        }
        self.assertEqual(
            verify("SRF-02", {"dimensions": {}}, mapping_without_entity).verdict,
            INCONCLUSIVE,
        )


class BackupExposureTests(unittest.TestCase):
    def _record(self, url: str, body: str, status: int = 200) -> dict:
        record = _record(url, body=body, status=status)
        return record

    def test_a_sql_dump_is_vulnerable(self) -> None:
        verdict = verify(
            "MIS-05",
            {"dimensions": {}},
            _mapping(baseline=[self._record("https://a.test/db.sql", "CREATE TABLE t (id int);")]),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_an_html_catch_all_is_not_vulnerable(self) -> None:
        """Many applications answer 200 for every path; that is not exposure."""
        verdict = verify(
            "MIS-05",
            {"dimensions": {}},
            _mapping(baseline=[self._record("https://a.test/db.bak", "<html>Not found</html>")]),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_404_is_not_vulnerable(self) -> None:
        verdict = verify(
            "MIS-05",
            {"dimensions": {}},
            _mapping(baseline=[self._record("https://a.test/x.bak", "gone", status=404)]),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_projected_html_page_is_not_exposed(self) -> None:
        record = self._record(
            "https://a.test/backup.zip",
            "[backup body omitted: 100 bytes, sha256 abc]",
        )
        record["_payload"]["response"]["body_is_html"] = True
        verdict = verify(
            "MIS-05", {"dimensions": {}}, _mapping(baseline=[record])
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_non_html_backup_starting_with_html_markup_is_still_exposed(self) -> None:
        """A real dump may begin with markup; the header, not the body, decides."""
        record = self._record(
            "https://a.test/db.sql",
            "<html>\nCREATE TABLE t (id int);",
        )
        record["_payload"]["response"]["body_is_html"] = False
        verdict = verify(
            "MIS-05", {"dimensions": {}}, _mapping(baseline=[record])
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_no_backup_path_is_inconclusive(self) -> None:
        verdict = verify(
            "MIS-05",
            {"dimensions": {}},
            _mapping(baseline=[self._record("https://a.test/index", "ok")]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class DebugExposureTests(unittest.TestCase):
    def _record(self, url: str, body: str, status: int = 200) -> dict:
        return _record(url, body=body, status=status)

    def test_a_stack_trace_is_vulnerable(self) -> None:
        verdict = verify(
            "MIS-02",
            {"dimensions": {}},
            _mapping(baseline=[self._record("https://a.test/debug", "Traceback (most recent call last): ...")]),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_gated_path_is_not_vulnerable(self) -> None:
        """401 or 403 on an administrative path is correct behaviour.

        The body deliberately contains a traceback marker: a framework that returns
        403 *and* a stack trace has still leaked internals, so the test only isolates
        the gating rule if the body would otherwise be reported. That is the case this
        asserts -- a 403 with a traceback must not be excused by the status.
        """
        verdict = verify(
            "MIS-02",
            {"dimensions": {}},
            _mapping(
                baseline=[
                    self._record(
                        "https://a.test/debug",
                        "Traceback (most recent call last): denied",
                        status=403,
                    )
                ]
            ),
        )
        # A gated endpoint that leaks no internals is not a finding; one that leaks
        # while gated still is. The verifier must judge the body, not the status.
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_plain_401_is_not_vulnerable(self) -> None:
        verdict = verify(
            "MIS-02",
            {"dimensions": {}},
            _mapping(baseline=[self._record("https://a.test/debug", "unauthorized", status=401)]),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_debug_path_without_disclosure_is_not_vulnerable(self) -> None:
        verdict = verify(
            "MIS-02",
            {"dimensions": {}},
            _mapping(baseline=[self._record("https://a.test/actuator", '{"status":"UP"}')]),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_no_debug_path_is_inconclusive(self) -> None:
        verdict = verify(
            "MIS-02",
            {"dimensions": {}},
            _mapping(baseline=[self._record("https://a.test/", "<html></html>")]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)
