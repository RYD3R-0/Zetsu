"""Deterministic local REST and GraphQL security fixtures.

Both protocol runtimes share synthetic identity, role, tenant, ownership, and
session services. They only model application authorization and data-exposure
behavior; no external request or execution path exists.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

from research_core.auth_mock import SyntheticAuthDomain
from research_core.dispatch import require_dispatch_grant
from research_core.domain import OperationIntent
from research_core.execution import RuntimeExchange
from research_core.graphql_protocol import validate_graphql_intent
from research_core.stateful_mock import StatefulMockDomain


def _headers(intent: OperationIntent) -> dict[str, str]:
    return {str(name).lower(): str(value) for name, value in intent.request_headers}


def _synthetic_marker(engagement_id: str, label: str, kind: str) -> str:
    digest = hashlib.sha256(
        f"{engagement_id}:{label}:{kind}".encode("utf-8")
    ).hexdigest()[:20]
    return f"zetsu_{kind}_{digest}"


class _SharedApiContext:
    def __init__(
        self,
        auth: SyntheticAuthDomain,
        stateful: StatefulMockDomain,
        *,
        secure: bool,
    ):
        self.auth = auth
        self.stateful = stateful
        self.secure = secure

    def resolve_auth(self, intent: OperationIntent) -> dict[str, object]:
        headers = _headers(intent)
        token = headers.get("x-mock-auth-session", "").strip()
        if token:
            resolved = self.auth.resolve_session(token)
            if resolved.get("valid"):
                return {
                    "authenticated": True,
                    "auth_session_supplied": True,
                    "account": resolved["account_label"],
                    "role": resolved["role"],
                    "tenant": resolved["tenant"],
                    "auth_level": resolved["auth_level"],
                    "session_ref": resolved["session_ref"],
                    "auth_reason": "",
                }
            return {
                "authenticated": False,
                "auth_session_supplied": True,
                "account": intent.account_context,
                "role": "",
                "tenant": "",
                "auth_level": "NONE",
                "session_ref": "",
                "auth_reason": str(resolved.get("reason") or "invalid_session"),
            }
        self.auth.ensure_seeded(intent.engagement_id)
        account = self.auth.get_account(intent.engagement_id, intent.account_context)
        if account is not None and str(account["state"]) == "ACTIVE":
            return {
                "authenticated": True,
                "auth_session_supplied": False,
                "account": str(account["label"]),
                "role": str(account["role"]),
                "tenant": str(account["tenant"]),
                "auth_level": "SYNTHETIC_CONTEXT",
                "session_ref": "",
                "auth_reason": "",
            }
        return {
            "authenticated": False,
            "auth_session_supplied": False,
            "account": intent.account_context,
            "role": "",
            "tenant": "",
            "auth_level": "NONE",
            "session_ref": "",
            "auth_reason": "no_authenticated_context",
        }

    def base_body(
        self,
        intent: OperationIntent,
        auth: dict[str, object],
        *,
        surface: str,
        mechanism: str,
    ) -> dict[str, object]:
        return {
            "fixture": f"stateful-{surface.lower()}-security",
            "api_surface": surface,
            "api_mechanism": mechanism,
            "method": intent.method.upper(),
            "authenticated": auth["authenticated"],
            "auth_session_supplied": auth["auth_session_supplied"],
            "account": auth["account"],
            "actor_context": auth["account"],
            "role": auth["role"],
            "tenant": auth["tenant"],
            "auth_level": auth["auth_level"],
            "session_ref": auth["session_ref"],
            "auth_reason": auth["auth_reason"],
            "synthetic": True,
            "network": "not-used",
        }

    def account_payload(self, engagement_id: str, label: str) -> dict[str, object] | None:
        account = self.auth.get_account(engagement_id, label)
        if account is None:
            return None
        return {
            "id": account["label"],
            "email": account["email"],
            "role": account["role"],
            "tenant": account["tenant"],
            "state": account["state"],
        }


class MockRestApiRuntime(_SharedApiContext):
    def __init__(
        self,
        auth: SyntheticAuthDomain,
        stateful: StatefulMockDomain,
        *,
        secure: bool = False,
    ):
        super().__init__(auth, stateful, secure=secure)
        self.calls = 0

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        self.calls += 1
        path = urlparse(intent.url).path or "/"
        auth = self.resolve_auth(intent)
        public = path.startswith("/api/rest/public")
        body = self.base_body(intent, auth, surface="REST", mechanism="REST")
        status = 200
        if not auth["authenticated"] and not public:
            status = 401
            body.update(
                {
                    "authorized": False,
                    "reason": "authentication_required",
                    "data_exposed": False,
                    "cross_user_access": False,
                    "cross_tenant_access": False,
                }
            )
        else:
            match = re.fullmatch(r"/api/rest/accounts/([^/]+)", path)
            if match:
                body.update(self._account(intent, auth, match.group(1)))
                status = int(body.pop("_status", 200))
            elif path == "/api/rest/admin/users":
                body.update(self._admin_users(intent, auth))
                status = int(body.pop("_status", 200))
            else:
                org_match = re.fullmatch(r"/api/rest/orgs/([^/]+)/members", path)
                order_match = re.fullmatch(r"/api/rest/orders/([^/]+)", path)
                job_match = re.fullmatch(r"/api/rest/jobs/([^/]+)", path)
                if org_match:
                    body.update(self._org_members(intent, auth, org_match.group(1)))
                    status = int(body.pop("_status", 200))
                elif order_match:
                    body.update(self._order(intent, auth, order_match.group(1)))
                    status = int(body.pop("_status", 200))
                elif job_match:
                    body.update(self._job(intent, auth, job_match.group(1)))
                    status = int(body.pop("_status", 200))
                elif path == "/api/rest/profile":
                    body.update(self._profile(intent, auth))
                    status = int(body.pop("_status", 200))
                elif public:
                    body.update(
                        {
                            "authorized": True,
                            "public": True,
                            "data": {"status": "ok"},
                            "data_exposed": False,
                        }
                    )
                else:
                    status = 404
                    body.update(
                        {
                            "authorized": False,
                            "reason": "unknown_rest_endpoint",
                            "data_exposed": False,
                        }
                    )
        return RuntimeExchange(
            request={
                "method": intent.method.upper(),
                "url": intent.url,
                "account_context": intent.account_context,
                "variation": intent.variation,
                "tenant": str(auth["tenant"]),
                "auth_session_supplied": bool(auth["auth_session_supplied"]),
                "auth_level": str(auth["auth_level"]),
                "api_surface": "REST",
            },
            response={
                "status": status,
                "headers": {"content-type": "application/json"},
                "body": __import__("json").dumps(body, sort_keys=True),
            },
        )

    def _account(self, intent: OperationIntent, auth, label: str) -> dict[str, object]:
        target = self.account_payload(intent.engagement_id, label)
        if target is None:
            return {
                "_status": 404,
                "authorized": False,
                "reason": "account_not_found",
                "object_owner": label,
            }
        own = auth["account"] == label
        if not own and self.secure:
            return {
                "_status": 403,
                "authorized": False,
                "object_owner": label,
                "cross_user_access": False,
                "cross_tenant_access": auth["tenant"] != target["tenant"],
                "data_exposed": False,
                "data": None,
            }
        sensitive = {}
        if not own:
            sensitive = {
                "email": target["email"],
                "synthetic_api_key": _synthetic_marker(
                    intent.engagement_id, label, "api_key"
                ),
            }
        return {
            "_status": 200,
            "authorized": own,
            "object_owner": label,
            "cross_user_access": not own,
            "cross_tenant_access": auth["tenant"] != target["tenant"],
            "data_exposed": not own,
            "data": target,
            "sensitive_fields": sensitive,
        }

    def _admin_users(self, intent: OperationIntent, auth) -> dict[str, object]:
        authorized = auth["role"] == "ADMIN"
        if not authorized and self.secure:
            return {
                "_status": 403,
                "function_authorized": False,
                "admin_data_exposed": False,
                "data": None,
            }
        users = [
            {
                "id": account["label"],
                "role": account["role"],
                "tenant": account["tenant"],
            }
            for account in self.auth.list_accounts(intent.engagement_id)
        ]
        return {
            "_status": 200,
            "function": "admin_users",
            "function_authorized": authorized,
            "admin_data_exposed": not authorized,
            "data": users,
        }

    def _org_members(
        self, intent: OperationIntent, auth, org_id: str
    ) -> dict[str, object]:
        authorized = auth["role"] == "ADMIN" and auth["tenant"] == org_id
        if not authorized and self.secure:
            return {
                "_status": 403,
                "function_authorized": False,
                "object_owner": org_id,
                "cross_tenant_access": auth["tenant"] != org_id,
                "data": None,
            }
        members = [
            {"id": account["label"], "role": account["role"]}
            for account in self.auth.list_accounts(intent.engagement_id)
            if account["tenant"] == org_id
        ]
        return {
            "_status": 200,
            "function": "org_members",
            "function_authorized": authorized,
            "object_owner": org_id,
            "cross_tenant_access": auth["tenant"] != org_id,
            "data_exposed": not authorized,
            "data": members,
        }

    def _order(self, intent: OperationIntent, auth, order_id: str) -> dict[str, object]:
        resource = self.stateful.get_resource(intent.engagement_id, order_id)
        if resource is None:
            return {
                "_status": 404,
                "authorized": False,
                "reason": "order_not_found",
                "object_owner": order_id,
            }
        owner = str(resource["owner_context"])
        tenant = str(resource["tenant"])
        own = auth["account"] == owner and auth["tenant"] == tenant
        if not own and self.secure:
            return {
                "_status": 403,
                "authorized": False,
                "object_owner": owner,
                "cross_user_access": auth["account"] != owner,
                "cross_tenant_access": auth["tenant"] != tenant,
                "data_exposed": False,
                "data": None,
            }
        return {
            "_status": 200,
            "authorized": own,
            "object_owner": owner,
            "object_type": "ORDER",
            "cross_user_access": auth["account"] != owner,
            "cross_tenant_access": auth["tenant"] != tenant,
            "data_exposed": not own,
            "data": {
                "id": order_id,
                "state": resource["state"],
                "owner": owner,
                "tenant": tenant,
            },
        }

    def _job(self, intent: OperationIntent, auth, job_id: str) -> dict[str, object]:
        job = self.stateful.get_processing_job(intent.engagement_id, job_id)
        if job is None:
            return {
                "_status": 404,
                "authorized": False,
                "reason": "job_not_found",
                "object_owner": job_id,
            }
        file = self.stateful.get_file(intent.engagement_id, str(job["file_id"]))
        if file is None:
            return {
                "_status": 404,
                "authorized": False,
                "reason": "job_file_missing",
                "object_owner": job_id,
            }
        owner = str(file["owner_context"])
        tenant = str(file["tenant"])
        own = auth["account"] == owner and auth["tenant"] == tenant
        if not own and self.secure:
            return {
                "_status": 403,
                "authorized": False,
                "object_owner": owner,
                "cross_user_access": auth["account"] != owner,
                "cross_tenant_access": auth["tenant"] != tenant,
                "data_exposed": False,
                "data": None,
            }
        return {
            "_status": 200,
            "authorized": own,
            "object_owner": owner,
            "object_type": "PROCESSING_JOB",
            "cross_user_access": auth["account"] != owner,
            "cross_tenant_access": auth["tenant"] != tenant,
            "data_exposed": not own,
            "data": {
                "job_id": job_id,
                "file_id": job["file_id"],
                "processor": job["processor"],
                "status": job["status"],
                "result": job["result"],
            },
        }

    def _profile(self, intent: OperationIntent, auth) -> dict[str, object]:
        account = self.account_payload(intent.engagement_id, str(auth["account"]))
        if account is None:
            return {"_status": 404, "authorized": False, "reason": "profile_missing"}
        sensitive = {}
        if not self.secure:
            sensitive = {
                "email": account["email"],
                "synthetic_api_key": _synthetic_marker(
                    intent.engagement_id, str(auth["account"]), "api_key"
                ),
                "synthetic_internal_note": "internal-only-fixture",
            }
        return {
            "_status": 200,
            "authorized": True,
            "object_owner": auth["account"],
            "data_exposed": bool(sensitive),
            "excessive_data_exposure": bool(sensitive),
            "data": account,
            "sensitive_fields": sensitive,
        }

    def authorization_matrix(self, engagement_id: str) -> list[dict[str, object]]:
        return self.auth.authorization_matrix(engagement_id)


class MockGraphQLRuntime(_SharedApiContext):
    def __init__(
        self,
        auth: SyntheticAuthDomain,
        stateful: StatefulMockDomain,
        *,
        secure: bool = False,
    ):
        super().__init__(auth, stateful, secure=secure)
        self.calls = 0

    def schema_summary(self) -> dict[str, object]:
        return {
            "query": ["viewer", "account(id)", "organization(id)", "order(id)", "file(id)", "search"],
            "mutation": ["updateProfile"],
            "types": {
                "Account": ["id", "email", "role", "tenant", "profile"],
                "Organization": ["id", "members", "tenant"],
                "Order": ["id", "state", "owner", "tenant"],
                "File": ["id", "owner", "tenant", "processing_status"],
            },
            "synthetic": True,
        }

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        self.calls += 1
        headers = _headers(intent)
        # Authoritative classification: parsed from the operation document and
        # bound to this exact intent. Legacy headers below provide fixture
        # arguments only; they cannot select a different operation type/field.
        descriptor = validate_graphql_intent(intent)
        auth = self.resolve_auth(intent)
        operation_type = descriptor.operation_type.value
        root_field = descriptor.root_field
        nested_path = headers.get("x-mock-graphql-nested", "").strip()
        object_id = headers.get("x-mock-graphql-id", "").strip()
        property_name = headers.get("x-mock-graphql-property", "").strip()
        property_value = headers.get("x-mock-graphql-value", "").strip()
        depth = _int_header(headers, "x-mock-graphql-depth", 3)
        complexity = _int_header(headers, "x-mock-graphql-complexity", 10)
        alias_count = _int_header(headers, "x-mock-graphql-alias-count", 1)
        body = self.base_body(intent, auth, surface="GRAPHQL", mechanism="GRAPHQL")
        body.update(
            {
                "graphql_operation_type": operation_type,
                "graphql_root_field": root_field,
                "graphql_nested_path": nested_path,
                "graphql_operation": f"{operation_type}:{root_field}",
                "graphql_document_sha256": descriptor.document_sha256,
                "graphql_operation_source": descriptor.source,
                "depth": depth,
                "complexity": complexity,
                "alias_count": alias_count,
                "depth_limited": False,
                "complexity_limited": False,
                "alias_limit_exceeded": False,
            }
        )
        status = 200
        if not auth["authenticated"] and root_field != "introspection":
            status = 401
            body.update(
                {
                    "graphql_authorized": False,
                    "reason": "authentication_required",
                    "data_exposed": False,
                    "cross_user_access": False,
                    "cross_tenant_access": False,
                }
            )
        elif self.secure and (depth > 5 or complexity > 100 or alias_count > 5):
            status = 400
            body.update(
                {
                    "graphql_authorized": False,
                    "depth_limited": depth > 5,
                    "complexity_limited": complexity > 100,
                    "alias_limit_exceeded": alias_count > 5,
                    "reason": "query_limit_exceeded",
                    "data_exposed": False,
                }
            )
        elif root_field == "viewer":
            account = self.account_payload(intent.engagement_id, str(auth["account"]))
            body.update(self._viewer(account, nested_path))
        elif root_field == "account":
            body.update(
                self._graphql_account(
                    intent, auth, object_id or str(auth["account"]), nested_path
                )
            )
            status = int(body.pop("_status", 200))
        elif root_field == "organization":
            body.update(
                self._graphql_organization(
                    intent, auth, object_id or str(auth["tenant"])
                )
            )
            status = int(body.pop("_status", 200))
        elif root_field == "order":
            body.update(self._graphql_order(intent, auth, object_id))
            status = int(body.pop("_status", 200))
        elif root_field == "file":
            body.update(self._graphql_file(intent, auth, object_id))
            status = int(body.pop("_status", 200))
        elif root_field == "updateProfile":
            result = self.auth.apply_property_update(
                intent.engagement_id,
                label=str(auth["account"]),
                property_name=property_name or "email",
                value=property_value or "updated@example.test",
                secure=self.secure,
            )
            body.update(result["body"])
            body["graphql_authorized"] = result["body"].get(
                "property_authorized", False
            )
            body["mass_assignment_applied"] = bool(
                result["body"].get("mass_assignment_applied", False)
            )
            status = int(result["status"])
        elif root_field == "search":
            body.update(
                {
                    "graphql_authorized": True,
                    "alias_count": alias_count,
                    "data_exposed": False,
                    "data": [{"id": "result-1", "tenant": auth["tenant"]}],
                }
            )
        elif root_field == "introspection":
            body.update(
                {
                    "graphql_authorized": True,
                    "introspection_enabled": True,
                    "schema": self.schema_summary(),
                    "data_exposed": False,
                }
            )
        else:
            status = 404
            body.update(
                {
                    "graphql_authorized": False,
                    "reason": "unknown_graphql_field",
                    "data_exposed": False,
                }
            )
        return RuntimeExchange(
            request={
                "method": intent.method.upper(),
                "url": intent.url,
                "account_context": intent.account_context,
                "variation": intent.variation,
                "tenant": str(auth["tenant"]),
                "auth_session_supplied": bool(auth["auth_session_supplied"]),
                "auth_level": str(auth["auth_level"]),
                "api_surface": "GRAPHQL",
                "graphql_operation_type": operation_type,
                "graphql_root_field": root_field,
            },
            response={
                "status": status,
                "headers": {"content-type": "application/json"},
                "body": __import__("json").dumps(body, sort_keys=True),
            },
        )

    def _viewer(self, account: dict[str, object] | None, nested_path: str) -> dict[str, object]:
        if account is None:
            return {
                "graphql_authorized": False,
                "reason": "viewer_missing",
                "data_exposed": False,
            }
        return {
            "graphql_authorized": True,
            "object_owner": account["id"],
            "data": account,
            "nested_path": nested_path,
            "data_exposed": False,
        }

    def _graphql_account(
        self,
        intent: OperationIntent,
        auth,
        label: str,
        nested_path: str,
    ) -> dict[str, object]:
        target = self.account_payload(intent.engagement_id, label)
        if target is None:
            return {
                "_status": 404,
                "graphql_authorized": False,
                "reason": "account_not_found",
                "object_owner": label,
            }
        own = auth["account"] == label
        if not own and self.secure:
            return {
                "_status": 403,
                "graphql_authorized": False,
                "object_owner": label,
                "cross_user_access": False,
                "cross_tenant_access": auth["tenant"] != target["tenant"],
                "data_exposed": False,
                "data": None,
            }
        sensitive = {}
        if not own:
            sensitive = {
                "email": target["email"],
                "synthetic_api_key": _synthetic_marker(
                    intent.engagement_id, label, "graphql_key"
                ),
            }
        return {
            "_status": 200,
            "graphql_authorized": own,
            "object_owner": label,
            "cross_user_access": not own,
            "cross_tenant_access": auth["tenant"] != target["tenant"],
            "nested_path": nested_path,
            "data_exposed": not own,
            "data": target,
            "sensitive_fields": sensitive,
        }

    def _graphql_organization(
        self, intent: OperationIntent, auth, org_id: str
    ) -> dict[str, object]:
        authorized = auth["role"] == "ADMIN" and auth["tenant"] == org_id
        if not authorized and self.secure:
            return {
                "_status": 403,
                "graphql_authorized": False,
                "function_authorized": False,
                "object_owner": org_id,
                "cross_tenant_access": auth["tenant"] != org_id,
                "data_exposed": False,
                "data": None,
            }
        members = [
            {"id": account["label"], "role": account["role"]}
            for account in self.auth.list_accounts(intent.engagement_id)
            if account["tenant"] == org_id
        ]
        return {
            "_status": 200,
            "graphql_authorized": authorized,
            "function_authorized": authorized,
            "object_owner": org_id,
            "cross_tenant_access": auth["tenant"] != org_id,
            "data_exposed": not authorized,
            "data": {"id": org_id, "members": members},
        }

    def _graphql_order(
        self, intent: OperationIntent, auth, order_id: str
    ) -> dict[str, object]:
        resource = self.stateful.get_resource(intent.engagement_id, order_id)
        if resource is None:
            return {
                "_status": 404,
                "graphql_authorized": False,
                "reason": "order_not_found",
                "object_owner": order_id,
            }
        owner = str(resource["owner_context"])
        tenant = str(resource["tenant"])
        own = auth["account"] == owner and auth["tenant"] == tenant
        if not own and self.secure:
            return {
                "_status": 403,
                "graphql_authorized": False,
                "object_owner": owner,
                "cross_user_access": auth["account"] != owner,
                "cross_tenant_access": auth["tenant"] != tenant,
                "data_exposed": False,
                "data": None,
            }
        return {
            "_status": 200,
            "graphql_authorized": own,
            "object_owner": owner,
            "object_type": "ORDER",
            "cross_user_access": auth["account"] != owner,
            "cross_tenant_access": auth["tenant"] != tenant,
            "data_exposed": not own,
            "data": {
                "id": order_id,
                "state": resource["state"],
                "owner": owner,
                "tenant": tenant,
            },
        }

    def _graphql_file(
        self, intent: OperationIntent, auth, file_id: str
    ) -> dict[str, object]:
        file = self.stateful.get_file(intent.engagement_id, file_id)
        if file is None:
            return {
                "_status": 404,
                "graphql_authorized": False,
                "reason": "file_not_found",
                "object_owner": file_id,
            }
        owner = str(file["owner_context"])
        tenant = str(file["tenant"])
        own = auth["account"] == owner and auth["tenant"] == tenant
        if not own and self.secure:
            return {
                "_status": 403,
                "graphql_authorized": False,
                "object_owner": owner,
                "cross_user_access": auth["account"] != owner,
                "cross_tenant_access": auth["tenant"] != tenant,
                "data_exposed": False,
                "data": None,
            }
        return {
            "_status": 200,
            "graphql_authorized": own,
            "object_owner": owner,
            "object_type": "FILE",
            "cross_user_access": auth["account"] != owner,
            "cross_tenant_access": auth["tenant"] != tenant,
            "data_exposed": not own,
            "data": {
                "id": file_id,
                "owner": owner,
                "tenant": tenant,
                "processing_status": file["processing_status"],
                "content_type": file["detected_mime"],
            },
        }


class MockAuthenticationRuntime:
    """Deterministic authentication/session runtime over the auth fixture."""

    def __init__(self, auth: SyntheticAuthDomain, *, secure: bool = False):
        self.auth = auth
        self.secure = secure
        self.calls = 0

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        self.calls += 1
        headers = _headers(intent)
        self.auth.ensure_seeded(intent.engagement_id)
        path = urlparse(intent.url).path or "/"
        mechanism = headers.get("x-mock-auth-mechanism", "").strip() or {
            "/auth/reset": "reset_token_reuse",
            "/auth/session": "session_invalidation",
            "/auth/mfa": "mfa_bypass",
            "/auth/login": "login_enumeration",
        }.get(path, "authentication")
        label = headers.get("x-mock-auth-label", intent.account_context).strip()
        token = headers.get("x-mock-auth-session", "").strip()
        if path == "/auth/reset":
            action = headers.get("x-mock-auth-action", "request").strip()
            if action == "request":
                result = self.auth.request_password_reset(
                    intent.engagement_id, label=label, secure=self.secure
                )
            elif action == "validate":
                result = self.auth.validate_reset_token(
                    intent.engagement_id,
                    label=label,
                    token=token,
                    secure=self.secure,
                )
            else:
                result = self.auth.reset_password(
                    intent.engagement_id,
                    label=label,
                    token=token,
                    new_password=headers.get(
                        "x-mock-auth-new-password", "Synthetic-New!"
                    ),
                    secure=self.secure,
                )
        elif path == "/auth/session":
            action = headers.get("x-mock-auth-action", "resolve").strip()
            if action == "logout":
                result = self.auth.logout(
                    intent.engagement_id, token, secure=self.secure
                )
            elif action == "rotate":
                result = self.auth.rotate_session(
                    intent.engagement_id, token, secure=self.secure
                )
            else:
                resolved = self.auth.resolve_session(token)
                result = {
                    "status": 200 if resolved.get("valid") else 401,
                    "body": {
                        "session_valid": bool(resolved.get("valid")),
                        "reason": resolved.get("reason", ""),
                        "auth_level": resolved.get("auth_level", ""),
                        "account": resolved.get("account_label", ""),
                        "role": resolved.get("role", ""),
                        "tenant": resolved.get("tenant", ""),
                        "session_ref": resolved.get("session_ref", ""),
                        "synthetic": True,
                    },
                }
        else:
            result = self.auth.login(
                intent.engagement_id,
                label=label,
                credential=headers.get("x-mock-auth-credential", ""),
                mfa_code=headers.get("x-mock-auth-mfa-code") or None,
                secure=self.secure,
                pre_auth_session_token=headers.get("x-mock-auth-pre-session") or None,
            )
        body = dict(result["body"])
        body["auth_mechanism"] = mechanism
        body["synthetic"] = True
        session = (
            self.auth.store.get_account_session(intent.session_id)
            if intent.session_id
            else None
        )
        request_tenant = str(
            body.get("tenant") or (session or {}).get("tenant", "")
        )
        return RuntimeExchange(
            request={
                "method": intent.method.upper(),
                "url": intent.url,
                "account_context": intent.account_context,
                "variation": intent.variation,
                "tenant": request_tenant,
                "auth_mechanism": mechanism,
                "auth_session_supplied": bool(token),
            },
            response={
                "status": int(result.get("status", 200)),
                "headers": {"content-type": "application/json"},
                "body": __import__("json").dumps(body, sort_keys=True),
            },
        )


def _int_header(headers: dict[str, str], name: str, default: int) -> int:
    try:
        return int(headers.get(name, str(default)))
    except (TypeError, ValueError):
        return default
