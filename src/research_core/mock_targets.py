"""Deterministic local target fixtures used by the mock-only Recon Engine.

Nothing in this module opens sockets, resolves DNS, launches a browser, or
contacts an external service. Fixtures are plain in-memory records.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class MockEndpoint:
    path_template: str
    methods: tuple[str, ...]
    function_class: str
    security_notes: str = ""
    class_key: str = ""


@dataclass(frozen=True)
class MockFeature:
    name: str
    description: str
    security_assumptions: tuple[str, ...]
    endpoints: tuple[MockEndpoint, ...]


@dataclass(frozen=True)
class MockApplication:
    origin: str
    name: str
    kind: str
    technology: str
    source_reference: str
    features: tuple[MockFeature, ...]


@dataclass(frozen=True)
class MockTarget:
    application: MockApplication
    metadata: dict[str, str] = field(default_factory=dict)


class MockTargetRegistry:
    """A fixed catalogue; no discovery traffic is generated."""

    def __init__(self, targets: list[MockTarget] | None = None):
        self._targets = list(targets) if targets is not None else _default_targets()
        origins = [target.application.origin for target in self._targets]
        if len(origins) != len(set(origins)):
            raise ValueError("Mock target origins must be unique")

    def list_targets(self) -> tuple[MockTarget, ...]:
        return tuple(self._targets)

    def get_target(self, origin: str) -> MockTarget | None:
        for target in self._targets:
            if target.application.origin == origin:
                return target
        return None


def _default_targets() -> list[MockTarget]:
    return [
        MockTarget(
            application=MockApplication(
                origin="https://app.example.test",
                name="Example Customer Portal",
                kind="WEB_APP",
                technology="mock-spa",
                source_reference="deterministic local fixture; not a real target",
                features=(
                    MockFeature(
                        name="Account profile",
                        description="Authenticated users can view and update profile data.",
                        security_assumptions=(
                            "Account records are bound to the authenticated user.",
                            "Profile updates reject fields outside the user's own account.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/api/accounts/{account_id}",
                                methods=("GET", "PATCH"),
                                function_class="ACCOUNT_MANAGEMENT",
                                security_notes="Object ownership boundary candidate.",
                            ),
                            MockEndpoint(
                                path_template="/api/profile",
                                methods=("GET", "PUT"),
                                function_class="ACCOUNT_MANAGEMENT",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="File attachments",
                        description="Users can upload and retrieve attachments.",
                        security_assumptions=(
                            "Attachment identifiers are unguessable or access-controlled.",
                            "Uploaded content type is validated server-side.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/api/files/{file_id}",
                                methods=("GET",),
                                function_class="FILE_HANDLING",
                                security_notes="Cross-account file access candidate.",
                            ),
                            MockEndpoint(
                                path_template="/api/files",
                                methods=("POST",),
                                function_class="FILE_HANDLING",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="Authentication and sessions",
                        description="Users authenticate, recover accounts, and manage sessions.",
                        security_assumptions=(
                            "Authentication errors do not disclose account existence.",
                            "MFA is required before the session becomes fully authenticated.",
                            "Password-reset tokens are bound, expiring, and single-use.",
                            "Logout and password reset invalidate active sessions.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/auth/login",
                                methods=("POST",),
                                function_class="AUTHENTICATION",
                                security_notes="Login, enumeration, and MFA boundary candidate.",
                            ),
                            MockEndpoint(
                                path_template="/auth/reset",
                                methods=("POST",),
                                function_class="AUTHENTICATION",
                                security_notes="Reset token binding and reuse candidate.",
                            ),
                            MockEndpoint(
                                path_template="/auth/session",
                                methods=("GET",),
                                function_class="AUTHENTICATION",
                                security_notes="Session validity and invalidation candidate.",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="REST tenant administration",
                        description="Tenant users and administrators access REST account and organization resources.",
                        security_assumptions=(
                            "REST object access is bound to the authenticated owner and tenant.",
                            "Administrative functions require the administrator role.",
                            "Equivalent REST and GraphQL operations enforce the same authorization.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/api/rest/accounts/{account_id}",
                                methods=("GET",),
                                function_class="REST_API",
                                security_notes="REST object-level authorization candidate.",
                            ),
                            MockEndpoint(
                                path_template="/api/rest/admin/users",
                                methods=("GET",),
                                function_class="REST_API",
                                security_notes="REST function-level authorization candidate.",
                            ),
                            MockEndpoint(
                                path_template="/api/rest/orgs/{org_id}/members",
                                methods=("GET",),
                                function_class="REST_API",
                                security_notes="REST tenant and role boundary candidate.",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="Organization administration",
                        description="Organization administrators manage members and roles.",
                        security_assumptions=(
                            "Only organization administrators can invite or remove members.",
                            "Role changes cannot cross tenant boundaries.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/api/orgs/{org_id}/members",
                                methods=("GET", "POST", "DELETE"),
                                function_class="ORGANIZATIONS",
                                security_notes="Role and tenant boundary candidate.",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="Search and pagination",
                        description="Users search records with filters, sorting, and pagination cursors.",
                        security_assumptions=(
                            "Search results are filtered to the caller's authorized records.",
                            "Pagination cursors cannot be tampered with to escape the result set.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/api/search",
                                methods=("GET",),
                                function_class="SEARCH",
                                security_notes="Filter and cursor authorization candidate.",
                            ),
                            MockEndpoint(
                                path_template="/api/search/{saved_search_id}",
                                methods=("GET", "PUT"),
                                function_class="SEARCH",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="Checkout workflow",
                        description="Customers manage carts, orders, and payment state transitions.",
                        security_assumptions=(
                            "Order state transitions follow the approved workflow.",
                            "A customer cannot read or mutate another customer's order.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/api/cart",
                                methods=("GET", "POST"),
                                function_class="BUSINESS_LOGIC",
                                security_notes="State-transition and price-integrity candidate.",
                            ),
                            MockEndpoint(
                                path_template="/api/orders/{order_id}",
                                methods=("GET", "PATCH"),
                                function_class="BUSINESS_LOGIC",
                                security_notes="Object ownership and workflow-order candidate.",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="Synthetic class fixtures",
                        description=(
                            "Safe local fixtures for class-specific security behavior: "
                            "injection, SSRF, XXE, traversal, deserialization, cache, "
                            "and browser security headers."
                        ),
                        security_assumptions=(
                            "Synthetic payload markers are not arbitrary attacker input.",
                            "Fixtures never open sockets, parse external entities, execute "
                            "commands, or launch a browser.",
                        ),
                        endpoints=(
                            MockEndpoint("/synthetic/sql", ("GET",), "CLASS_FIXTURE", class_key="sql_injection"),
                            MockEndpoint("/synthetic/xss", ("GET",), "CLASS_FIXTURE", class_key="reflected_xss"),
                            MockEndpoint("/synthetic/fetch", ("GET",), "CLASS_FIXTURE", class_key="ssrf"),
                            MockEndpoint("/synthetic/xml", ("GET",), "CLASS_FIXTURE", class_key="xxe"),
                            MockEndpoint("/synthetic/file", ("GET",), "CLASS_FIXTURE", class_key="path_traversal"),
                            MockEndpoint("/synthetic/deserialize", ("GET",), "CLASS_FIXTURE", class_key="deserialization"),
                            MockEndpoint("/synthetic/cache", ("GET",), "CLASS_FIXTURE", class_key="cache_poisoning"),
                            MockEndpoint("/synthetic/headers", ("GET",), "CLASS_FIXTURE", class_key="security_header"),
                            MockEndpoint("/synthetic/command", ("GET",), "CLASS_FIXTURE", class_key="command_injection"),
                            MockEndpoint("/synthetic/template", ("GET",), "CLASS_FIXTURE", class_key="ssti"),
                            MockEndpoint("/synthetic/ldap", ("GET",), "CLASS_FIXTURE", class_key="ldap_injection"),
                            MockEndpoint("/synthetic/redirect", ("GET",), "CLASS_FIXTURE", class_key="open_redirect"),
                            MockEndpoint("/synthetic/csrf", ("GET",), "CLASS_FIXTURE", class_key="csrf"),
                            MockEndpoint("/synthetic/debug", ("GET",), "CLASS_FIXTURE", class_key="debug_exposure"),
                            MockEndpoint("/synthetic/parser", ("GET",), "CLASS_FIXTURE", class_key="parser_processing"),
                        ),
                    ),
                    MockFeature(
                        name="GraphQL profile",
                        description="SPA profile view queries and mutates data through GraphQL.",
                        security_assumptions=(
                            "GraphQL resolvers enforce the same authorization as REST endpoints.",
                            "Node identifiers cannot be used to resolve another account's data.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/graphql",
                                methods=("POST",),
                                function_class="GRAPHQL",
                                security_notes="Resolver-level authorization candidate.",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="Notifications",
                        description="Users receive real-time notifications over WebSocket and SSE.",
                        security_assumptions=(
                            "Subscriptions are scoped to the authenticated account and tenant.",
                            "Reconnect tokens cannot be reused across sessions.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/api/notifications",
                                methods=("GET",),
                                function_class="REALTIME",
                            ),
                            MockEndpoint(
                                path_template="/ws/notifications",
                                methods=("GET",),
                                function_class="REALTIME",
                                security_notes="WebSocket subscription authorization candidate.",
                            ),
                        ),
                    ),
                ),
            )
        ),
        MockTarget(
            application=MockApplication(
                origin="https://api.example.test",
                name="Example API",
                kind="API",
                technology="mock-json-api",
                source_reference="deterministic local fixture; not a real target",
                features=(
                    MockFeature(
                        name="API keys",
                        description="Tenants issue and revoke API keys.",
                        security_assumptions=(
                            "A key can only manage resources in its own tenant.",
                            "Revoked keys stop working immediately.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/v1/keys",
                                methods=("GET", "POST"),
                                function_class="API_KEYS",
                            ),
                            MockEndpoint(
                                path_template="/v1/keys/{key_id}",
                                methods=("GET", "DELETE"),
                                function_class="API_KEYS",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="Billing",
                        description="Tenant billing summaries and invoices.",
                        security_assumptions=(
                            "Billing data is scoped to the authenticated tenant.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/v1/billing/{tenant_id}",
                                methods=("GET",),
                                function_class="BILLING",
                                security_notes="Tenant isolation candidate.",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="GraphQL API",
                        description="Tenant-scoped GraphQL queries and mutations.",
                        security_assumptions=(
                            "GraphQL field authorization matches REST policy.",
                            "Tenant identifiers cannot cross resolver boundaries.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/graphql",
                                methods=("POST",),
                                function_class="GRAPHQL",
                                security_notes="Field-level tenant isolation candidate.",
                            ),
                        ),
                    ),
                    MockFeature(
                        name="Bulk export",
                        description="Tenants export filtered records asynchronously.",
                        security_assumptions=(
                            "Export jobs return only the requesting tenant's records.",
                            "Download tokens are single-use and expire.",
                        ),
                        endpoints=(
                            MockEndpoint(
                                path_template="/v1/exports",
                                methods=("POST",),
                                function_class="DATA_EXPORT",
                            ),
                            MockEndpoint(
                                path_template="/v1/exports/{export_id}/download",
                                methods=("GET",),
                                function_class="DATA_EXPORT",
                                security_notes="Export ownership and token reuse candidate.",
                            ),
                        ),
                    ),
                ),
            )
        ),
    ]
