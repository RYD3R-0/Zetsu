"""The authorization, authentication and business-logic verifiers.

Every class in this family is a differential: the same operation under two authorization
or state conditions, where the second should have been refused. The failure mode they
share is treating a `200` as success. A login wall, an error page, a redirect target and a
correctly-authorized admin all answer `200`.

So each verifier here is tested against **three** cases, and the negative ones matter more
than the positive:

  * the vulnerable case, where the specific observable is present;
  * the *tempting* case, where the status says success and the observable does not;
  * the under-determined case, where the evidence cannot answer the question.

The second group is the point. A verifier that reports VULNERABLE for any 200 is worse
than no verifier, because its findings cannot be trusted and a researcher has no way to
tell the real ones from the noise.
"""
from __future__ import annotations

import unittest

from research_core.class_verifiers import (
    INCONCLUSIVE,
    NOT_VULNERABLE,
    VERIFIERS,
    VULNERABLE,
    verify,
)


def record(
    url: str,
    *,
    status: int = 200,
    body: str = "",
    headers: dict | None = None,
    request_headers: dict | None = None,
    request_body: str = "",
    method: str = "GET",
) -> dict:
    return {
        "valid": True,
        "role": "baseline",
        "_payload": {
            "request": {
                "url": url,
                "method": method,
                "headers": dict(request_headers or {}),
                "body": request_body,
            },
            "response": {
                "status": status,
                "headers": dict(headers or {}),
                "body": body,
            },
        },
    }


def mapping(**roles: list[dict]) -> dict:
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


def scope(**dimensions: str) -> dict:
    return {"dimensions": dict(dimensions)}


class EveryVerifierFailsClosed(unittest.TestCase):
    def test_each_registered_verifier_is_inconclusive_with_no_evidence(self) -> None:
        for subclass in VERIFIERS:
            with self.subTest(subclass=subclass):
                verdict = verify(subclass, scope(), {})
                self.assertIsNotNone(verdict)
                self.assertEqual(
                    verdict.verdict,
                    INCONCLUSIVE,
                    f"{subclass} produced {verdict.verdict} with no evidence",
                )
                self.assertFalse(verdict.confirms)


class AuthenticationTests(unittest.TestCase):
    """AUTH-01: a resource that requires authentication, reachable without it."""

    def test_same_protected_object_without_credentials_is_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-01",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/accounts/8842",
                        body='{"id": "8842", "email": "owner@a.test"}',
                        request_headers={"Authorization": "Bearer owner"},
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/api/accounts/8842",
                        body='{"id": "8842", "email": "owner@a.test"}',
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_login_wall_is_not_a_bypass(self) -> None:
        """The tempting wrong answer: 200 on an unauthenticated request."""
        verdict = verify(
            "AUTH-01",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/accounts/8842",
                        body='{"id": "8842"}',
                        request_headers={"Authorization": "Bearer owner"},
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/api/accounts/8842",
                        body='<form method="post"><input type="password" name="pw"></form>',
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_an_error_page_is_not_a_bypass(self) -> None:
        verdict = verify(
            "AUTH-01",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/me",
                        body='{"id": "1"}',
                        request_headers={"Authorization": "Bearer owner"},
                    )
                ],
                alternate=[
                    record("https://a.test/api/me", body="Access denied")
                ],
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_different_resource_is_inconclusive(self) -> None:
        verdict = verify(
            "AUTH-01",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/me",
                        body='{"id": "1"}',
                        request_headers={"Authorization": "Bearer owner"},
                    )
                ],
                alternate=[record("https://a.test/public", body='{"id": "1"}')],
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def _live_auth_pair(self, control_status: int, *, with_control: bool = True):
        owner = record("https://a.test/private/broken", body="[object ids: 1]")
        owner["_payload"]["request"]["account_context"] = "account-a"
        owner["_payload"]["request"]["authenticated"] = True
        owner["_payload"]["response"]["object_ids"] = ["1"]
        anonymous = record("https://a.test/private/broken", body="[object ids: 1]")
        anonymous["_payload"]["request"]["account_context"] = "account-b"
        anonymous["_payload"]["request"]["authenticated"] = False
        anonymous["_payload"]["response"]["object_ids"] = ["1"]
        roles = {"baseline": [owner], "alternate": [anonymous]}
        if with_control:
            control = record(
                "https://a.test/private",
                status=control_status,
                body=(
                    "[object ids: 1]" if control_status < 300 else ""
                ),
            )
            control["_payload"]["request"]["account_context"] = "anonymous"
            control["_payload"]["request"]["authenticated"] = False
            control["_payload"]["response"]["object_ids"] = (
                ["1"] if control_status < 300 else []
            )
            roles["control"] = [control]
        return verify("AUTH-01", scope(), mapping(**roles))

    def test_live_protected_reference_plus_shared_object_is_vulnerable(self) -> None:
        verdict = self._live_auth_pair(401)
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_public_reference_is_inconclusive(self) -> None:
        verdict = self._live_auth_pair(200)
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_a_broken_reference_is_inconclusive(self) -> None:
        verdict = self._live_auth_pair(500)
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_evidence_without_a_reference_is_inconclusive(self) -> None:
        verdict = self._live_auth_pair(401, with_control=False)
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_anonymous_refusal_is_not_vulnerable(self) -> None:
        owner = record("https://a.test/private/broken", body="[object ids: 1]")
        owner["_payload"]["request"]["account_context"] = "account-a"
        owner["_payload"]["request"]["authenticated"] = True
        owner["_payload"]["response"]["object_ids"] = ["1"]
        anonymous = record(
            "https://a.test/private/broken",
            status=401,
            body="[object ids: none]",
        )
        anonymous["_payload"]["request"]["account_context"] = "account-b"
        anonymous["_payload"]["request"]["authenticated"] = False
        anonymous["_payload"]["response"]["object_ids"] = []
        control = record("https://a.test/private", status=401, body="")
        control["_payload"]["request"]["authenticated"] = False
        verdict = verify(
            "AUTH-01",
            scope(),
            mapping(
                baseline=[owner],
                alternate=[anonymous],
                control=[control],
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)


class MfaTests(unittest.TestCase):
    def test_protected_content_without_the_factor_is_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-04",
            scope(),
            mapping(
                baseline=[record("https://a.test/mfa", status=401, body="")],
                control=[
                    record(
                        "https://a.test/settings",
                        body='{"id": "9", "email": "me@a.test"}',
                        request_headers={"Cookie": "s=mfa-done"},
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/settings",
                        body='{"id": "9", "email": "me@a.test"}',
                        request_headers={"Cookie": "s=no-mfa"},
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_an_unchallenged_resource_is_inconclusive(self) -> None:
        """If the challenged request already succeeded, no gate is visible."""
        verdict = verify(
            "AUTH-04",
            scope(),
            mapping(
                baseline=[record("https://a.test/settings", body='{"id": "9"}')],
                alternate=[record("https://a.test/settings", body='{"id": "9"}')],
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class SessionTests(unittest.TestCase):
    def test_a_session_that_does_not_rotate_is_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-05",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/session",
                        body='{"state": "anonymous"}',
                        request_headers={"Cookie": "sid=abc123"},
                    ),
                    record(
                        "https://a.test/login",
                        body='{"ok": true}',
                        request_headers={"Cookie": "sid=abc123"},
                        method="POST",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_rotated_session_is_not_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-05",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/session",
                        body='{"state": "anonymous"}',
                        request_headers={"Cookie": "sid=anon"},
                    ),
                    record(
                        "https://a.test/login",
                        body='{"ok": true}',
                        request_headers={"Cookie": "sid=fresh"},
                        method="POST",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)


class RegistrationTests(unittest.TestCase):
    def test_an_account_created_without_the_duplicate_check_is_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-07",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/register",
                        body='{"message": "Account created, check your inbox"}',
                        request_body="email=taken@a.test",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_refused_duplicate_is_not_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-07",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/register",
                        status=409,
                        body='{"error": "email already exists"}',
                        request_body="email=taken@a.test",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_bare_200_is_inconclusive(self) -> None:
        verdict = verify(
            "AUTH-07",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/register",
                        body="<html>Register</html>",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class ObjectAuthorizationTests(unittest.TestCase):
    def _cross_identity(
        self,
        subclass: str,
        body_other: str,
        status_other: int = 200,
        *,
        tenant_a: str = "",
        tenant_b: str = "",
    ):
        owner_headers = {"Authorization": "Bearer alice"}
        other_headers = {"Authorization": "Bearer bob"}
        if tenant_a:
            owner_headers["Tenant"] = tenant_a
        if tenant_b:
            other_headers["Tenant"] = tenant_b
        return verify(
            subclass,
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/orders/5512",
                        body='{"id": "5512", "owner": "alice", "total": 40}',
                        request_headers=owner_headers,
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/api/orders/5512",
                        status=status_other,
                        body=body_other,
                        request_headers=other_headers,
                    )
                ],
            ),
        )

    def test_cross_identity_object_read_is_vulnerable(self) -> None:
        verdict = self._cross_identity(
            "AZ-01", '{"id": "5512", "owner": "alice", "total": 40}'
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_refusal_is_not_vulnerable(self) -> None:
        verdict = self._cross_identity(
            "AZ-01", '{"error": "forbidden"}', status_other=403
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_different_object_is_inconclusive(self) -> None:
        """Both succeeded, but no shared identifier shows it is the same object."""
        verdict = self._cross_identity("AZ-01", '{"id": "9001", "owner": "bob"}')
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_tenant_and_principal_variants_share_the_shape(self) -> None:
        tenant = self._cross_identity(
            "AZ-04",
            '{"id": "5512", "owner": "alice"}',
            tenant_a="tenant-a",
            tenant_b="tenant-b",
        )
        self.assertEqual(tenant.verdict, VULNERABLE)
        principal = self._cross_identity(
            "AZ-06", '{"id": "5512", "owner": "alice"}'
        )
        self.assertEqual(principal.verdict, VULNERABLE)

    def test_tenant_isolation_requires_declared_distinct_tenants(self) -> None:
        missing = self._cross_identity(
            "AZ-04", '{"id": "5512", "owner": "alice"}'
        )
        self.assertEqual(missing.verdict, INCONCLUSIVE)
        self.assertIn("declared tenant", missing.reason)
        same = self._cross_identity(
            "AZ-04",
            '{"id": "5512", "owner": "alice"}',
            tenant_a="tenant-a",
            tenant_b="tenant-a",
        )
        self.assertEqual(same.verdict, INCONCLUSIVE)
        self.assertIn("same tenant", same.reason)

    def _live_cross_identity(
        self,
        subclass: str,
        other_ids: list[str],
        other_status: int = 200,
        control_status: int = 401,
        *,
        tenant_a: str = "",
        tenant_b: str = "",
        other_account: str = "account-b",
    ):
        owner = record(
            "https://a.test/api/orders/5512", body="[object ids: 5512]"
        )
        owner["_payload"]["request"]["account_context"] = "account-a"
        owner["_payload"]["request"]["authenticated"] = True
        owner["_payload"]["response"]["object_ids"] = ["5512"]
        if tenant_a:
            owner["_payload"]["request"]["tenant"] = tenant_a
        other = record(
            "https://a.test/api/orders/5512", body="[object ids: 5512]"
        )
        other["_payload"]["request"]["account_context"] = other_account
        other["_payload"]["request"]["authenticated"] = True
        other["_payload"]["response"]["object_ids"] = other_ids
        other["_payload"]["response"]["status"] = other_status
        if tenant_b:
            other["_payload"]["request"]["tenant"] = tenant_b
        control = record(
            "https://a.test/api/orders/5512",
            status=control_status,
            body=(
                "[object ids: 5512]" if control_status < 300 else ""
            ),
        )
        control["_payload"]["response"]["object_ids"] = (
            ["5512"] if control_status < 300 else []
        )
        return verify(
            subclass,
            scope(),
            mapping(
                baseline=[owner],
                alternate=[other],
                control=[control],
            ),
        )

    def test_live_account_contexts_and_object_ids_are_enough(self) -> None:
        verdict = self._live_cross_identity("AZ-01", ["5512"])
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_live_tenant_isolation_needs_two_different_declared_tenants(self) -> None:
        verdict = self._live_cross_identity(
            "AZ-04",
            ["5512"],
            tenant_a="tenant-a",
            tenant_b="tenant-b",
        )
        self.assertEqual(verdict.verdict, VULNERABLE)
        unlabelled = self._live_cross_identity("AZ-04", ["5512"])
        self.assertEqual(unlabelled.verdict, INCONCLUSIVE)
        same = self._live_cross_identity(
            "AZ-04",
            ["5512"],
            tenant_a="tenant-a",
            tenant_b="tenant-a",
        )
        self.assertEqual(same.verdict, INCONCLUSIVE)
        same_identity = self._live_cross_identity(
            "AZ-04",
            ["5512"],
            tenant_a="tenant-a",
            tenant_b="tenant-b",
            other_account="account-a",
        )
        self.assertEqual(same_identity.verdict, INCONCLUSIVE)
        public = self._live_cross_identity(
            "AZ-04",
            ["5512"],
            tenant_a="tenant-a",
            tenant_b="tenant-b",
            control_status=200,
        )
        self.assertEqual(public.verdict, NOT_VULNERABLE)

    def test_tenant_labels_must_be_recorded_on_the_exchange_not_just_the_scope(
        self,
    ) -> None:
        verdict = verify(
            "AZ-04",
            scope(owner_tenant="tenant-a", principal_tenant="tenant-b"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/orders/5512",
                        body='{"id": "5512", "owner": "alice"}',
                        request_headers={"Authorization": "Bearer alice"},
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/api/orders/5512",
                        body='{"id": "5512", "owner": "alice"}',
                        request_headers={"Authorization": "Bearer bob"},
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)
        self.assertIn("declared tenant", verdict.reason)

    def test_a_public_object_is_not_vulnerable(self) -> None:
        """The anonymous control returning the object means there is no boundary."""
        verdict = self._live_cross_identity(
            "AZ-01", ["5512"], control_status=200
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_broken_anonymous_control_is_inconclusive(self) -> None:
        """A 500 is not an authorization refusal, so protection is unproven."""
        verdict = self._live_cross_identity(
            "AZ-01", ["5512"], control_status=500
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_same_account_context_is_inconclusive(self) -> None:
        owner = record(
            "https://a.test/api/orders/5512", body="[object ids: 5512]"
        )
        owner["_payload"]["request"]["account_context"] = "account-a"
        owner["_payload"]["request"]["authenticated"] = True
        owner["_payload"]["response"]["object_ids"] = ["5512"]
        other = record(
            "https://a.test/api/orders/5512", body="[object ids: 5512]"
        )
        other["_payload"]["request"]["account_context"] = "account-a"
        other["_payload"]["request"]["authenticated"] = True
        other["_payload"]["response"]["object_ids"] = ["5512"]
        verdict = verify(
            "AZ-01",
            scope(),
            mapping(baseline=[owner], alternate=[other]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_a_missing_authenticated_flag_is_inconclusive(self) -> None:
        """Account context alone is not proof that the request was authenticated."""
        owner = record(
            "https://a.test/api/orders/5512", body="[object ids: 5512]"
        )
        owner["_payload"]["request"]["account_context"] = "account-a"
        owner["_payload"]["response"]["object_ids"] = ["5512"]
        other = record(
            "https://a.test/api/orders/5512", body="[object ids: 5512]"
        )
        other["_payload"]["request"]["account_context"] = "account-b"
        other["_payload"]["response"]["object_ids"] = ["5512"]
        verdict = verify(
            "AZ-01",
            scope(),
            mapping(baseline=[owner], alternate=[other]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_refusal_is_not_vulnerable(self) -> None:
        verdict = self._live_cross_identity(
            "AZ-01", [], other_status=403
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_live_different_object_ids_are_inconclusive(self) -> None:
        verdict = self._live_cross_identity("AZ-01", ["9001"])
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class FunctionAuthorizationTests(unittest.TestCase):
    def test_a_function_reached_without_the_role_is_vulnerable(self) -> None:
        verdict = verify(
            "AZ-02",
            scope(),
            mapping(
                control=[
                    record(
                        "https://a.test/admin/users",
                        body='{"users": [{"id": "101"}]}',
                        request_headers={"Authorization": "Bearer admin"},
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/admin/users",
                        body='{"users": [{"id": "101"}]}',
                        request_headers={"Authorization": "Bearer user"},
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_function_that_does_not_work_for_anyone_is_inconclusive(self) -> None:
        verdict = verify(
            "AZ-02",
            scope(),
            mapping(
                control=[
                    record(
                        "https://a.test/admin/users",
                        status=404,
                        body="not found",
                        request_headers={"Authorization": "Bearer admin"},
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/admin/users",
                        status=404,
                        body="not found",
                        request_headers={"Authorization": "Bearer user"},
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def _live_bfla(
        self,
        *,
        anonymous_status: int = 401,
        under_status: int = 200,
        with_status: int = 200,
        under_ids: tuple[str, ...] = ("1",),
        with_ids: tuple[str, ...] = ("1",),
        include_anonymous: bool = True,
        scope_source: str = "",
    ):
        anonymous = record(
            "https://a.test/admin/users",
            status=anonymous_status,
            body=(
                "[object ids: 1]" if anonymous_status < 300 else ""
            ),
        )
        anonymous["_payload"]["request"]["account_context"] = "anonymous"
        anonymous["_payload"]["request"]["authenticated"] = False
        anonymous["_payload"]["response"]["object_ids"] = (
            ["1"] if anonymous_status < 300 else []
        )
        control = record(
            "https://a.test/admin/users",
            status=with_status,
            body="[object ids: 1]" if with_status < 300 else "",
        )
        control["_payload"]["request"]["account_context"] = "account-a"
        control["_payload"]["request"]["authenticated"] = True
        control["_payload"]["response"]["object_ids"] = (
            list(with_ids) if with_status < 300 else []
        )
        under = record(
            "https://a.test/admin/users",
            status=under_status,
            body="[object ids: 1]" if under_status < 300 else "",
        )
        under["_payload"]["request"]["account_context"] = "account-b"
        under["_payload"]["request"]["authenticated"] = True
        under["_payload"]["response"]["object_ids"] = (
            list(under_ids) if under_status < 300 else []
        )
        return verify(
            "AZ-02",
            {"source": scope_source, "dimensions": {}} if scope_source else scope(),
            mapping(
                baseline=[anonymous] if include_anonymous else [],
                control=[control],
                alternate=[under],
            ),
        )

    def test_live_roles_and_anonymous_control_are_enough(self) -> None:
        verdict = self._live_bfla()
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_live_public_function_is_inconclusive(self) -> None:
        verdict = self._live_bfla(anonymous_status=200)
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_unproven_authentication_is_inconclusive(self) -> None:
        verdict = self._live_bfla(anonymous_status=404)
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_missing_anonymous_control_is_inconclusive(self) -> None:
        """A control-bearing live mapping cannot skip the anonymous witness."""
        verdict = self._live_bfla(include_anonymous=False)
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_a_live_scope_source_requires_the_anonymous_witness(self) -> None:
        """The scope source, not a per-record flag, decides what is live."""
        control = record(
            "https://a.test/admin/users", body='{"users": [{"id": "101"}]}'
        )
        under = record(
            "https://a.test/admin/users", body='{"users": [{"id": "101"}]}'
        )
        verdict = verify(
            "AZ-02",
            {"source": "generated-live-bfla", "dimensions": {}},
            mapping(control=[control], alternate=[under]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)
        self.assertIn("anonymous", verdict.reason)

    def test_a_live_scope_source_with_the_witness_is_vulnerable(self) -> None:
        verdict = self._live_bfla(scope_source="generated-live-bfla")
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_live_scope_source_public_anonymous_response_is_inconclusive(self) -> None:
        verdict = self._live_bfla(
            scope_source="generated-live-bfla", anonymous_status=200
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_legacy_explicit_anonymous_evidence_is_still_checked(self) -> None:
        control = record(
            "https://a.test/admin/users", body='{"users": [{"id": "101"}]}'
        )
        under = record(
            "https://a.test/admin/users", body='{"users": [{"id": "101"}]}'
        )
        anonymous = record(
            "https://a.test/admin/users", body='{"users": [{"id": "101"}]}'
        )
        verdict = verify(
            "AZ-02",
            scope(),
            mapping(
                control=[control],
                alternate=[under],
                anonymous=[anonymous],
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_privileged_failure_is_inconclusive(self) -> None:
        verdict = self._live_bfla(with_status=500)
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_under_privileged_refusal_is_not_vulnerable(self) -> None:
        verdict = self._live_bfla(under_status=403)
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_live_different_results_are_inconclusive(self) -> None:
        verdict = self._live_bfla(under_ids=("2",))
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_live_no_object_id_is_inconclusive(self) -> None:
        verdict = self._live_bfla(with_ids=(), under_ids=())
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class PrivilegeTests(unittest.TestCase):
    def test_a_privileged_property_read_back_as_elevated_is_vulnerable(self) -> None:
        verdict = verify(
            "AZ-03",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/me",
                        body='{"id": "7", "role": "admin", "is_admin": true}',
                        request_body='{"role": "admin"}',
                        method="PATCH",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_writing_without_effect_is_not_vulnerable(self) -> None:
        verdict = verify(
            "AZ-03",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/me",
                        body='{"id": "7", "role": "user"}',
                        request_body='{"role": "admin"}',
                        method="PATCH",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_mass_assignment_needs_the_value_to_persist(self) -> None:
        verdict = verify(
            "AZ-05",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/users",
                        body='{"id": "3", "is_admin": true}',
                        request_body='{"is_admin": true}',
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_mass_assignment_without_persistence_is_inconclusive(self) -> None:
        verdict = verify(
            "AZ-05",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/users",
                        body='{"id": "3"}',
                        request_body='{"is_admin": true}',
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class CrossApiTests(unittest.TestCase):
    def test_one_interface_refusing_and_another_allowing_is_vulnerable(self) -> None:
        verdict = verify(
            "AZ-07",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/v1/orders/9",
                        status=403,
                        body='{"error": "forbidden"}',
                    )
                ],
                alternate=[
                    record(
                        "https://b.test/graphql",
                        body='{"data": {"order": {"id": "9"}}}',
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_single_interface_is_inconclusive(self) -> None:
        verdict = verify(
            "AZ-07",
            scope(),
            mapping(baseline=[record("https://a.test/api/orders/9", body='{"id": "9"}')]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class CsrfTests(unittest.TestCase):
    def test_a_state_change_without_the_control_token_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-01",
            scope(),
            mapping(
                control=[
                    record(
                        "https://a.test/account/email",
                        status=403,
                        body='{"error": "invalid csrf token"}',
                        request_body="csrf=wrong&email=x@y.test",
                        method="POST",
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/account/email",
                        body='{"ok": true, "email": "x@y.test"}',
                        request_body="email=x@y.test",
                        method="POST",
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_an_endpoint_that_never_required_a_token_is_inconclusive(self) -> None:
        """The token-protected control succeeded, so the token is not the gate."""
        verdict = verify(
            "BRW-01",
            scope(),
            mapping(
                control=[
                    record(
                        "https://a.test/account/email",
                        body='{"ok": true}',
                        request_body="csrf=good&email=x@y.test",
                        method="POST",
                    )
                ],
                alternate=[
                    record(
                        "https://a.test/account/email",
                        body='{"ok": true}',
                        request_body="email=x@y.test",
                        method="POST",
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class CacheTests(unittest.TestCase):
    def test_reflected_input_in_a_cacheable_response_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-07",
            scope(synthetic_payload="zetsu-canary"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/?cb=zetsu-canary",
                        body="<html>zetsu-canary</html>",
                        headers={"cache-control": "public, max-age=600"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_reflection_without_caching_is_not_vulnerable(self) -> None:
        """The header alone is not the finding; the cache must be allowed to store it."""
        verdict = verify(
            "BRW-07",
            scope(synthetic_payload="zetsu-canary"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/?cb=zetsu-canary",
                        body="<html>zetsu-canary</html>",
                        headers={"cache-control": "no-store"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_zero_freshness_response_is_not_shared_storable(self) -> None:
        for header in ("max-age=0", "s-maxage=0", "public, max-age=0"):
            with self.subTest(header=header):
                verdict = verify(
                    "BRW-07",
                    scope(synthetic_payload="zetsu-canary"),
                    mapping(
                        baseline=[
                            record(
                                "https://a.test/?q=zetsu-canary",
                                body="<html>zetsu-canary</html>",
                                headers={"cache-control": header},
                            )
                        ]
                    ),
                )
                self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_private_or_no_cache_is_not_shared_storable(self) -> None:
        for header in ("private, max-age=60", "no-cache, max-age=60"):
            with self.subTest(header=header):
                verdict = verify(
                    "BRW-07",
                    scope(synthetic_payload="zetsu-canary"),
                    mapping(
                        baseline=[
                            record(
                                "https://a.test/?q=zetsu-canary",
                                body="<html>zetsu-canary</html>",
                                headers={"cache-control": header},
                            )
                        ]
                    ),
                )
                self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_bare_positive_freshness_is_shared_storable(self) -> None:
        verdict = verify(
            "BRW-07",
            scope(synthetic_payload="zetsu-canary"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/?q=zetsu-canary",
                        body="<html>zetsu-canary</html>",
                        headers={"cache-control": "max-age=60"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_public_without_freshness_is_not_shared_storable(self) -> None:
        verdict = verify(
            "BRW-07",
            scope(synthetic_payload="zetsu-canary"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/?q=zetsu-canary",
                        body="<html>zetsu-canary</html>",
                        headers={"cache-control": "public"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_folded_directives_are_not_shared_storable_in_either_order(self) -> None:
        for header in (
            "max-age=60, private",
            "private, max-age=60",
            "public, max-age=60, s-maxage=0",
            "s-maxage=0, public, max-age=60",
        ):
            with self.subTest(header=header):
                verdict = verify(
                    "BRW-07",
                    scope(synthetic_payload="zetsu-canary"),
                    mapping(
                        baseline=[
                            record(
                                "https://a.test/?q=zetsu-canary",
                                body="<html>zetsu-canary</html>",
                                headers={"cache-control": header},
                            )
                        ]
                    ),
                )
                self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_vary_star_is_not_shared_storable(self) -> None:
        verdict = verify(
            "BRW-07",
            scope(synthetic_payload="zetsu-canary"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/?q=zetsu-canary",
                        body="<html>zetsu-canary</html>",
                        headers={
                            "cache-control": "public, max-age=60",
                            "vary": "*",
                        },
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_vary_on_cookie_or_authorization_is_not_shared_storable(self) -> None:
        for vary in ("Cookie", "Authorization", "Accept-Encoding, Cookie"):
            with self.subTest(vary=vary):
                verdict = verify(
                    "BRW-07",
                    scope(synthetic_payload="zetsu-canary"),
                    mapping(
                        baseline=[
                            record(
                                "https://a.test/?q=zetsu-canary",
                                body="<html>zetsu-canary</html>",
                                headers={
                                    "cache-control": "public, max-age=60",
                                    "vary": vary,
                                },
                            )
                        ]
                    ),
                )
                self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_vary_on_a_non_identity_header_is_shared_storable(self) -> None:
        verdict = verify(
            "BRW-07",
            scope(synthetic_payload="zetsu-canary"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/?q=zetsu-canary",
                        body="<html>zetsu-canary</html>",
                        headers={
                            "cache-control": "public, max-age=60",
                            "vary": "Accept-Encoding",
                        },
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_an_authorization_bearing_request_is_not_shared_storable(self) -> None:
        verdict = verify(
            "BRW-07",
            scope(synthetic_payload="zetsu-canary"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/?q=zetsu-canary",
                        body="<html>zetsu-canary</html>",
                        headers={"cache-control": "max-age=60"},
                        request_headers={"Authorization": "Bearer secret"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_authenticated_content_with_a_public_directive_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-08",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/account",
                        body='{"id": "1", "email": "me@a.test"}',
                        headers={"cache-control": "public, max-age=300"},
                        request_headers={"Cookie": "sid=abc"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_private_directive_is_not_vulnerable(self) -> None:
        verdict = verify(
            "BRW-08",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/account",
                        body='{"id": "1"}',
                        headers={"cache-control": "private, max-age=300"},
                        request_headers={"Cookie": "sid=abc"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_live_authentication_flag_with_a_public_directive_is_vulnerable(self) -> None:
        item = record(
            "https://a.test/account",
            body="[authenticated response: 100 bytes]",
            headers={"cache-control": "public, max-age=300"},
        )
        item["_payload"]["request"]["authenticated"] = True
        verdict = verify("BRW-08", scope(), mapping(baseline=[item]))
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_live_authentication_flag_with_a_private_directive_is_not_vulnerable(self) -> None:
        item = record(
            "https://a.test/account",
            body="[response: 100 bytes]",
            headers={"cache-control": "private, no-store"},
        )
        item["_payload"]["request"]["authenticated"] = True
        verdict = verify("BRW-08", scope(), mapping(baseline=[item]))
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_s_maxage_zero_is_not_shared_cacheable(self) -> None:
        item = record(
            "https://a.test/account",
            body="[response: 100 bytes]",
            headers={"cache-control": "s-maxage=0"},
            request_headers={"Cookie": "sid=abc"},
        )
        verdict = verify("BRW-08", scope(), mapping(baseline=[item]))
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_no_cache_with_public_is_not_shared_cacheable(self) -> None:
        item = record(
            "https://a.test/account",
            body="[response: 100 bytes]",
            headers={"cache-control": "public, no-cache"},
            request_headers={"Cookie": "sid=abc"},
        )
        verdict = verify("BRW-08", scope(), mapping(baseline=[item]))
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_positive_s_maxage_is_shared_cacheable(self) -> None:
        item = record(
            "https://a.test/account",
            body="[response: 100 bytes]",
            headers={"cache-control": "s-maxage=60"},
            request_headers={"Cookie": "sid=abc"},
        )
        verdict = verify("BRW-08", scope(), mapping(baseline=[item]))
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_cache_control_directive_parsing_is_tolerant(self) -> None:
        for header in (
            "PUBLIC, max-age=60",
            "public , max-age=60",
            's-maxage="60"',
        ):
            item = record(
                "https://a.test/account",
                body="[response: 100 bytes]",
                headers={"cache-control": header},
                request_headers={"Cookie": "sid=abc"},
            )
            verdict = verify("BRW-08", scope(), mapping(baseline=[item]))
            self.assertEqual(verdict.verdict, VULNERABLE, header)


class OriginTests(unittest.TestCase):
    def test_a_state_change_from_a_foreign_origin_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-09",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/transfer",
                        body='{"ok": true}',
                        request_headers={"Origin": "https://evil.example"},
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_the_application_own_origin_is_not_vulnerable(self) -> None:
        verdict = verify(
            "BRW-09",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/api/transfer",
                        body='{"ok": true}',
                        request_headers={"Origin": "https://a.test"},
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class CommandInjectionTests(unittest.TestCase):
    def test_shell_output_absent_from_the_control_is_vulnerable(self) -> None:
        verdict = verify(
            "INJ-06",
            scope(),
            mapping(
                control=[record("https://a.test/ping", body='{"result": "ok"}')],
                baseline=[
                    record(
                        "https://a.test/ping?host=;id",
                        body='{"result": "uid=33(www-data) gid=33(www-data)"}',
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_the_string_sent_back_is_not_output(self) -> None:
        verdict = verify(
            "INJ-06",
            scope(),
            mapping(
                control=[record("https://a.test/ping", body='{"result": "ok"}')],
                baseline=[record("https://a.test/ping?host=;id", body='{"result": ";id"}')],
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_output_already_in_the_control_is_not_attributable(self) -> None:
        verdict = verify(
            "INJ-06",
            scope(),
            mapping(
                control=[
                    record(
                        "https://a.test/status",
                        body="Linux build 6.1.0-generic",
                    )
                ],
                baseline=[
                    record(
                        "https://a.test/status?x=;uname -a",
                        body="Linux build 6.1.0-generic",
                    )
                ],
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)


class QueryInjectionTests(unittest.TestCase):
    def test_a_driver_exception_is_vulnerable(self) -> None:
        verdict = verify(
            "INJ-08",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/search?q=*)(uid=*",
                        status=500,
                        body="javax.naming.directory.InvalidSearchFilterException",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_generic_error_is_inconclusive(self) -> None:
        """A generic 500 says nothing about which parser reacted."""
        verdict = verify(
            "INJ-08",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/search?q=*)(uid=*",
                        status=500,
                        body="Internal Server Error",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)


class AuthConfigTests(unittest.TestCase):
    def test_a_default_credential_accepted_is_vulnerable(self) -> None:
        verdict = verify(
            "MIS-06",
            scope(default_credential="admin:admin"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/login",
                        body='{"token": "issued"}',
                        request_body="username=admin&password=admin",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_refused_default_is_not_vulnerable(self) -> None:
        verdict = verify(
            "MIS-06",
            scope(default_credential="admin:admin"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/login",
                        status=401,
                        body='{"error": "invalid credentials"}',
                        request_body="username=admin&password=admin",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)


class FileTests(unittest.TestCase):
    def test_uploaded_active_content_returned_intact_is_vulnerable(self) -> None:
        verdict = verify(
            "SRF-04",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/files/logo.svg",
                        body='<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
                        request_body='<svg><script>alert(1)</script></svg>',
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_acceptance_without_retrieval_is_inconclusive(self) -> None:
        verdict = verify(
            "SRF-04",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/files",
                        body='{"stored": true}',
                        request_body='<svg><script>alert(1)</script></svg>',
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_parser_internals_disclosed_is_vulnerable(self) -> None:
        verdict = verify(
            "SRF-06",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/convert",
                        status=500,
                        body="ImageMagick: Unsupported file format at delegate.c:1024",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_clean_rejection_is_not_vulnerable(self) -> None:
        verdict = verify(
            "SRF-06",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/convert",
                        status=400,
                        body='{"error": "unsupported file type"}',
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)


class BusinessLogicTests(unittest.TestCase):
    def test_a_negative_total_is_vulnerable(self) -> None:
        verdict = verify(
            "BL-02",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/cart/checkout",
                        body='{"total": -40.0, "currency": "USD"}',
                        request_body="quantity=-1",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_confirmed_amount_that_differs_is_vulnerable(self) -> None:
        verdict = verify(
            "BL-02",
            scope(expected_amount="40.00"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/checkout",
                        body='{"total": 1.0}',
                        request_body="total=1.0",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_the_expected_amount_is_not_vulnerable(self) -> None:
        verdict = verify(
            "BL-02",
            scope(expected_amount="40.00"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/checkout",
                        body='{"total": 40.0}',
                        request_body="total=40.0",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_token_reuse_is_vulnerable(self) -> None:
        verdict = verify(
            "BL-05",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/redeem?nonce=abcdef123456",
                        body='{"ok": true}',
                        method="POST",
                    ),
                    record(
                        "https://a.test/redeem?nonce=abcdef123456",
                        body='{"ok": true}',
                        method="POST",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_distinct_tokens_are_not_vulnerable(self) -> None:
        verdict = verify(
            "BL-05",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/redeem?nonce=abcdef123456", body='{"ok": true}'),
                    record("https://a.test/redeem?nonce=zzzzzz999999", body='{"ok": true}'),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_skipped_step_is_vulnerable(self) -> None:
        verdict = verify(
            "BL-01",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/checkout/step/3", body='{"ok": true}', method="POST")
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_starting_at_the_first_step_is_not_vulnerable(self) -> None:
        verdict = verify(
            "BL-01",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/checkout/step/1", body='{"ok": true}', method="POST")
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_identical_responses_are_idempotency_not_a_race(self) -> None:
        """Two successes with the same body is correct behaviour."""
        verdict = verify(
            "BL-03",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/pay", body='{"id": "txn-1"}', request_body="key=k1", method="POST"),
                    record("https://a.test/pay", body='{"id": "txn-1"}', request_body="key=k1", method="POST"),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_two_distinct_results_from_one_request_is_vulnerable(self) -> None:
        verdict = verify(
            "BL-03",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/pay", body='{"id": "txn-1"}', request_body="key=k1", method="POST"),
                    record("https://a.test/pay", body='{"id": "txn-2"}', request_body="key=k1", method="POST"),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_toctou_use_after_revocation_is_vulnerable(self) -> None:
        verdict = verify(
            "BL-04",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/check/access?doc=9", body='{"allowed": true}'),
                    record("https://a.test/doc/9/revoke", body='{"revoked": true}', method="POST"),
                    record("https://a.test/doc/9/download", body='{"content": "secret"}'),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_check_with_no_revocation_is_inconclusive(self) -> None:
        verdict = verify(
            "BL-04",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/check/access?doc=9", body='{"allowed": true}'),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class AccountAndRecoveryTests(unittest.TestCase):
    def test_a_token_in_the_response_body_is_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-03",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/forgot/reset",
                        body='{"sent": true, "token": "abc123def456ghi"}',
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_token_reused_is_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-03",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/reset?token=abc123def456",
                        body='{"ok": true}',
                        method="POST",
                    ),
                    record(
                        "https://a.test/reset?token=abc123def456",
                        body='{"ok": true}',
                        method="POST",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_credential_redirected_off_site_is_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-06",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/oauth/authorize?redirect_uri=https://evil.example/cb",
                        status=302,
                        headers={"location": "https://evil.example/cb?code=SECRET123456"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_an_on_site_redirect_is_inconclusive(self) -> None:
        verdict = verify(
            "AUTH-06",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/oauth/authorize",
                        status=302,
                        headers={"location": "https://a.test/cb?code=SECRET123456"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_an_identity_change_followed_by_authentication_is_vulnerable(self) -> None:
        verdict = verify(
            "AUTH-02",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/account/email",
                        body='{"ok": true}',
                        request_body="email=attacker@evil.test",
                        method="POST",
                    ),
                    record(
                        "https://a.test/login",
                        body='{"token": "issued"}',
                        method="POST",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_login_request_carrying_an_email_is_not_the_change_leg(self) -> None:
        """A login body also names an email; it must not stand in for the
        identity-change leg, or every successful login would look like a
        takeover."""
        verdict = verify(
            "AUTH-02",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/account/email",
                        status=403,
                        body='{"error": "forbidden"}',
                        request_body="email=attacker@evil.test",
                        method="POST",
                    ),
                    record(
                        "https://a.test/login",
                        body='{"token": "issued"}',
                        request_body="email=attacker@evil.test",
                        method="POST",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_a_change_that_never_authenticates_is_inconclusive(self) -> None:
        verdict = verify(
            "AUTH-02",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/account/email",
                        body='{"ok": true, "pending_verification": true}',
                        request_body="email=attacker@evil.test",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class CacheInfrastructureTests(unittest.TestCase):
    def test_another_identity_content_on_a_cache_hit_is_vulnerable(self) -> None:
        verdict = verify(
            "MIS-07",
            scope(other_identity_marker="alice@a.test"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/profile",
                        body='{"email": "alice@a.test"}',
                        headers={"cf-cache-status": "HIT"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_no_cache_hit_is_inconclusive(self) -> None:
        verdict = verify(
            "MIS-07",
            scope(other_identity_marker="alice@a.test"),
            mapping(
                baseline=[
                    record(
                        "https://a.test/profile",
                        body='{"email": "alice@a.test"}',
                        headers={"cache-control": "no-store"},
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class DeserializationTests(unittest.TestCase):
    def test_execution_artefact_is_vulnerable(self) -> None:
        verdict = verify(
            "SRF-07",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/import",
                        body="uid=33(www-data) gid=33(www-data) groups=33(www-data)",
                        request_body="rO0ABXNy...",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_acceptance_without_effect_is_inconclusive(self) -> None:
        verdict = verify(
            "SRF-07",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/import",
                        body='{"accepted": true}',
                        request_body="rO0ABXNy...",
                        method="POST",
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class SensitiveDisclosureTests(unittest.TestCase):
    """MIS-01: a credential-shaped value in a response a visitor should not have."""

    def test_a_credential_shaped_value_is_vulnerable(self) -> None:
        for body in (
            'API_KEY=AKIAIOSFODNN7EXAMPLE\n',
            "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n",
            'ghp_' + "a" * 30 + '\n',
            "aws_access_key_id = wJalrXUtnFEMIexample\n",
        ):
            with self.subTest(body=body[:30]):
                verdict = verify(
                    "MIS-01",
                    scope(),
                    mapping(
                        baseline=[
                            record("https://a.test/secrets", body=body),
                        ]
                    ),
                )
                self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_refused_or_clean_configuration_path_is_not_vulnerable(self) -> None:
        for status, body in ((403, "AccessDenied"), (200, "Configuration is protected.")):
            with self.subTest(status=status):
                verdict = verify(
                    "MIS-01",
                    scope(),
                    mapping(
                        baseline=[
                            record("https://a.test/secrets", status=status, body=body),
                        ]
                    ),
                )
                self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_the_projection_flag_decides_without_storing_the_body(self) -> None:
        """Live Evidence stores a boolean, never the secret itself."""
        flagged = record("https://a.test/.env", body="[credential-shaped value present]")
        flagged["_payload"]["response"]["secret_signature_present"] = True
        verdict = verify("MIS-01", scope(), mapping(baseline=[flagged]))
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_an_unrelated_path_is_inconclusive(self) -> None:
        verdict = verify(
            "MIS-01",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/index", body="API_KEY=AKIAIOSFODNN7EXAMPLE"),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)


class StorageExposureTests(unittest.TestCase):
    """MIS-03: an anonymous listing of a storage location."""

    def test_a_storage_listing_is_vulnerable(self) -> None:
        verdict = verify(
            "MIS-03",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/storage/",
                        body="<ListBucketResult><Contents><Key>a</Key></Contents></ListBucketResult>",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_refusal_is_the_control_not_a_finding(self) -> None:
        verdict = verify(
            "MIS-03",
            scope(),
            mapping(
                baseline=[
                    record(
                        "https://a.test/storage/",
                        status=403,
                        body="<Error><Code>AccessDenied</Code></Error>",
                    ),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_non_storage_path_is_inconclusive(self) -> None:
        verdict = verify(
            "MIS-03",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/index", body="<ListBucketResult/>"),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_the_projection_flag_decides_without_storing_the_listing(self) -> None:
        flagged = record("https://a.test/files/", body="[storage listing present]")
        flagged["_payload"]["response"]["storage_listing_present"] = True
        verdict = verify("MIS-03", scope(), mapping(baseline=[flagged]))
        self.assertEqual(verdict.verdict, VULNERABLE)


class ClickjackingFramingTests(unittest.TestCase):
    """BRW-03: a state-changing page served with no framing protection."""

    def form_record(self, url: str, headers: dict | None = None, *, body: str = "<form action='/x'></form>") -> dict:
        item = record(url, body=body, headers=headers)
        item["_payload"]["response"]["form_present"] = True
        return item

    def test_an_unprotected_form_page_is_vulnerable(self) -> None:
        verdict = verify(
            "BRW-03",
            scope(),
            mapping(baseline=[self.form_record("https://a.test/settings")]),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_xfo_and_frame_ancestors_are_both_controls(self) -> None:
        for headers in (
            {"X-Frame-Options": "DENY"},
            {"X-Frame-Options": "SAMEORIGIN"},
            {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"},
        ):
            with self.subTest(headers=headers):
                verdict = verify(
                    "BRW-03",
                    scope(),
                    mapping(
                        baseline=[
                            self.form_record("https://a.test/settings", headers=headers)
                        ]
                    ),
                )
                self.assertEqual(verdict.verdict, NOT_VULNERABLE)

    def test_a_page_without_a_form_is_not_evaluated(self) -> None:
        verdict = verify(
            "BRW-03",
            scope(),
            mapping(
                baseline=[
                    record("https://a.test/settings", body="<html>information</html>"),
                ]
            ),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_a_wrong_xfo_value_is_not_a_control(self) -> None:
        verdict = verify(
            "BRW-03",
            scope(),
            mapping(
                baseline=[
                    self.form_record(
                        "https://a.test/settings", {"X-Frame-Options": "ALLOW-FROM https://b.test"}
                    )
                ]
            ),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)


class CacheInfrastructureTests(unittest.TestCase):
    """MIS-07: a shared cache serving one identity's content to another."""

    def leak_mapping(self, alternate_marker: str, alternate_x_cache: str = "HIT") -> dict:
        def entry(context: str, marker: str, x_cache: str) -> dict:
            item = record(
                "https://a.test/profile/cache",
                body=f"[identity marker: {marker}]",
                headers={"Cache-Control": "public, max-age=60", "X-Cache": x_cache},
            )
            item["_payload"]["request"]["account_context"] = context
            return item

        return mapping(
            baseline=[
                entry("account-a", "zetsu-identity-a", "MISS"),
                entry("account-b", alternate_marker, alternate_x_cache),
            ],
        )

    def test_a_hit_serving_another_identity_is_vulnerable(self) -> None:
        verdict = verify(
            "MIS-07",
            scope(subclass_ids="MIS-07", marker="zetsu-identity-a"),
            self.leak_mapping("zetsu-identity-a"),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_positive_age_is_hit_evidence(self) -> None:
        item = record(
            "https://a.test/profile/cache",
            body="[identity marker: zetsu-identity-a]",
            headers={"Cache-Control": "public", "Age": "12"},
        )
        item["_payload"]["request"]["account_context"] = "account-b"
        verdict = verify(
            "MIS-07",
            scope(subclass_ids="MIS-07", marker="zetsu-identity-a"),
            mapping(baseline=[item]),
        )
        self.assertEqual(verdict.verdict, VULNERABLE)

    def test_a_miss_or_own_content_is_not_a_finding(self) -> None:
        for alternate_marker, alternate_x_cache in (
            ("zetsu-identity-b", "HIT"),   # keyed correctly
            ("zetsu-identity-a", "MISS"),  # no hit evidence
        ):
            with self.subTest(marker=alternate_marker, x_cache=alternate_x_cache):
                verdict = verify(
                    "MIS-07",
                    scope(subclass_ids="MIS-07", marker="zetsu-identity-a"),
                    self.leak_mapping(alternate_marker, alternate_x_cache),
                )
                self.assertEqual(verdict.verdict, INCONCLUSIVE)

    def test_no_cache_headers_is_inconclusive(self) -> None:
        item = record("https://a.test/profile/cache", body="[identity marker: zetsu-identity-a]")
        item["_payload"]["request"]["account_context"] = "account-b"
        verdict = verify(
            "MIS-07",
            scope(subclass_ids="MIS-07", marker="zetsu-identity-a"),
            mapping(baseline=[item]),
        )
        self.assertEqual(verdict.verdict, INCONCLUSIVE)
