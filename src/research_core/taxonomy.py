"""Versioned multidimensional vulnerability taxonomy registry."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from research_core.store import Store

DIMENSIONS = {"VULNERABILITY_CLASS", "ATTACK_SURFACE", "ROOT_CAUSE", "IMPACT"}
TAXONOMY_VERSION = 1

# Proposed taxonomy identifiers are deliberately multidimensional. API is a
# surface/security domain, never a vulnerability family in its own right.
CLASSES = [
    ("AUTH-01", "AUTH", "Authentication bypass", "Authentication controls can be bypassed."),
    ("AUTH-02", "AUTH", "Account takeover", "Identity ownership can be transferred without authorization."),
    ("AUTH-03", "AUTH", "Password reset/recovery flaw", "Recovery tokens or channels are unsafe."),
    ("AUTH-04", "AUTH", "MFA/2FA weakness", "A second factor can be bypassed, replayed, or downgraded."),
    ("AUTH-05", "AUTH", "Session management flaw", "Session issuance, rotation, or revocation is unsafe."),
    ("AUTH-06", "AUTH", "OAuth/OIDC flaw", "Federation parameters or token trust are insufficient."),
    ("AUTH-07", "AUTH", "Registration/lifecycle flaw", "Identity creation or lifecycle verification is unsafe."),
    ("AZ-01", "AZ", "IDOR/BOLA", "Object-level authorization is missing or inconsistent."),
    ("AZ-02", "AZ", "BFLA", "Function/action-level authorization is missing or inconsistent."),
    ("AZ-03", "AZ", "Horizontal/vertical privilege escalation", "An identity gains unauthorized privilege."),
    ("AZ-04", "AZ", "Tenant isolation failure", "Cross-tenant access or state change is possible."),
    ("AZ-05", "AZ", "Mass assignment/property authorization", "Privileged properties can be written without authorization."),
    ("AZ-06", "AZ", "Object/function/property authorization", "A resource, action, or field lacks the required authorization boundary."),
    ("AZ-07", "AZ", "Cross-API authorization inconsistency", "Equivalent resources are authorized differently across interfaces."),
    ("INJ-01", "INJ", "Reflected XSS", "Untrusted input executes in an immediate response context."),
    ("INJ-02", "INJ", "Stored XSS", "Persisted untrusted content executes in a later context."),
    ("INJ-03", "INJ", "DOM XSS", "Client-side source-to-sink flow executes untrusted data."),
    ("INJ-04", "INJ", "SQL injection", "Untrusted input changes SQL query semantics."),
    ("INJ-05", "INJ", "NoSQL injection", "Untrusted input changes NoSQL query semantics."),
    ("INJ-06", "INJ", "OS command injection", "Untrusted input reaches command execution."),
    ("INJ-07", "INJ", "Server-side template injection", "Untrusted input is evaluated by a template engine."),
    ("INJ-08", "INJ", "LDAP/XPath injection", "Untrusted input changes directory or XML query semantics."),
    ("INJ-09", "INJ", "HTML injection", "Untrusted markup is rendered without script execution."),
    ("INJ-10", "INJ", "Client-side data-flow/DOM security", "Client-side flows or browser APIs violate a trust boundary."),
    ("SRF-01", "SRF", "SSRF", "A server-side request can be redirected to an unauthorized destination."),
    ("SRF-02", "SRF", "XXE", "An XML parser resolves external entities unexpectedly."),
    ("SRF-03", "SRF", "Path traversal", "Path containment is broken."),
    ("SRF-04", "SRF", "Unsafe file upload", "Upload authorization, type, or processing is unsafe."),
    ("SRF-05", "SRF", "File retrieval/ownership flaw", "Stored-file identity or ownership is not enforced."),
    ("SRF-06", "SRF", "File processing/parser flaw", "Processing of file content or metadata is unsafe."),
    ("SRF-07", "SRF", "Insecure deserialization", "Serialized input is trusted across a security boundary."),
    ("BRW-01", "BRW", "CSRF", "A state-changing request lacks anti-CSRF protection."),
    ("BRW-02", "BRW", "CORS misconfiguration", "Origin trust allows unauthorized browser reads."),
    ("BRW-03", "BRW", "Clickjacking", "Framing enables UI redress."),
    ("BRW-04", "BRW", "Open redirect", "An untrusted destination is followed or trusted."),
    ("BRW-05", "BRW", "HTTP request smuggling", "Request parser boundaries disagree."),
    ("BRW-06", "BRW", "Host header vulnerability", "Host/forwarded input violates a trust boundary."),
    ("BRW-07", "BRW", "Cache poisoning", "Unkeyed input is stored and served to another context."),
    ("BRW-08", "BRW", "Cache deception", "Authenticated content is cached as public."),
    ("BRW-09", "BRW", "Origin/Referer validation flaw", "Browser-supplied headers are trusted unsafely."),
    ("BL-01", "BL", "Workflow bypass", "Workflow ordering or preconditions can be bypassed."),
    ("BL-02", "BL", "Price/quantity/transaction manipulation", "Economic values or transaction results are client-controlled."),
    ("BL-03", "BL", "Race condition", "Concurrent operations violate an invariant."),
    ("BL-04", "BL", "TOCTOU", "State changes between a check and its use."),
    ("BL-05", "BL", "Replay/token reuse", "A nonce, token, or operation can be reused."),
    ("BL-06", "BL", "State-transition/multi-step authorization flaw", "Authorization or state is inconsistent across workflow steps."),
    ("MIS-01", "MIS", "Sensitive information disclosure", "Sensitive data is exposed to an unauthorized context."),
    ("MIS-02", "MIS", "Debug/administrative exposure", "Debug or admin functionality is exposed."),
    ("MIS-03", "MIS", "Insecure cloud/storage configuration", "Storage or cloud permissions are over-broad."),
    ("MIS-04", "MIS", "Security header/browser policy weakness", "Browser policy headers are insufficient."),
    ("MIS-05", "MIS", "Backup/sensitive file exposure", "Sensitive backup or configuration files are exposed."),
    ("MIS-06", "MIS", "Authentication/configuration mistake", "Unsafe defaults or configuration weaken authentication."),
    ("MIS-07", "MIS", "Caching/infrastructure misconfiguration", "Shared infrastructure or caches leak or confuse data."),
]

SURFACES = [
    ("SURF-WEB-UI", "Browser/web UI"),
    ("SURF-API-REST", "REST API"),
    ("SURF-API-GRAPHQL", "GraphQL API"),
    ("SURF-API-WORKFLOW", "API workflow/operation"),
    ("SURF-WS-SSE", "WebSocket/SSE realtime channel"),
    ("SURF-AUTH-FLOW", "Authentication/federation flow"),
    ("SURF-FILE-UPLOAD", "File upload"),
    ("SURF-FILE-RETRIEVAL", "File retrieval/download"),
    ("SURF-FILE-PROCESSING", "File processing/conversion"),
    ("SURF-WORKFLOW", "Business workflow/state transition"),
    ("SURF-ADMIN-DEBUG", "Admin/debug surface"),
    ("SURF-CLOUD-STORAGE", "Cloud/storage surface"),
    ("SURF-BROWSER-PROTOCOL", "Browser/protocol surface"),
    ("SURF-EXPORT-IMPORT", "Export/import surface"),
]

ROOT_CAUSES = [
    ("RC-AUTHZ-OBJECT", "Missing object-level authorization"),
    ("RC-AUTHZ-FUNCTION", "Missing function/action authorization"),
    ("RC-AUTHZ-PROPERTY", "Missing property/field authorization"),
    ("RC-TENANT-SCOPE", "Incorrect tenant scope enforcement"),
    ("RC-INPUT-HANDLING", "Unsafe input handling"),
    ("RC-PARSER-DIFFERENTIAL", "Parser or protocol differential"),
    ("RC-STATE-VALIDATION", "Missing workflow/state validation"),
    ("RC-RACE-ORDER", "Unsafe concurrency or ordering"),
    ("RC-TRUST-BOUNDARY", "Incorrect trust boundary"),
    ("RC-CONFIGURATION", "Unsafe configuration/default"),
    ("RC-TOKEN-BINDING", "Missing token/session binding"),
    ("RC-FILE-IDENTITY", "Missing file/resource identity enforcement"),
]

IMPACTS = [
    ("IMPACT-DATA-DISCLOSURE", "Unauthorized data disclosure"),
    ("IMPACT-DATA-MODIFICATION", "Unauthorized data modification"),
    ("IMPACT-PRIVILEGE-ESCALATION", "Privilege escalation"),
    ("IMPACT-ACCOUNT-TAKEOVER", "Account takeover"),
    ("IMPACT-CODE-EXECUTION", "Code execution"),
    ("IMPACT-SERVICE-ABUSE", "Service/resource abuse"),
    ("IMPACT-DENIAL-OF-SERVICE", "Denial of service"),
    ("IMPACT-BUSINESS-VALUE-LOSS", "Business/financial value loss"),
    ("IMPACT-BOUNDARY-BYPASS", "Security boundary bypass"),
]

API_MIGRATIONS = {
    "API-01": "SURF-API-REST",
    "API-02": "SURF-API-GRAPHQL",
    "API-03": "SURF-API-WORKFLOW",
    "API-04": "SURF-API-REST",
    "API-05": "SURF-API-WORKFLOW",
    "API-06": "SURF-WS-SSE",
    "API-07": "SURF-API-REST",
}


FAMILY_RELATIONS = {
    "AUTH": (["SURF-AUTH-FLOW", "SURF-WEB-UI"], ["RC-TOKEN-BINDING", "RC-TRUST-BOUNDARY"], ["IMPACT-ACCOUNT-TAKEOVER", "IMPACT-PRIVILEGE-ESCALATION"]),
    "AZ": (["SURF-API-REST", "SURF-API-GRAPHQL", "SURF-WORKFLOW", "SURF-FILE-RETRIEVAL"], ["RC-AUTHZ-OBJECT", "RC-AUTHZ-FUNCTION", "RC-TENANT-SCOPE", "RC-AUTHZ-PROPERTY"], ["IMPACT-DATA-DISCLOSURE", "IMPACT-DATA-MODIFICATION", "IMPACT-PRIVILEGE-ESCALATION"]),
    "INJ": (["SURF-WEB-UI", "SURF-API-REST"], ["RC-INPUT-HANDLING"], ["IMPACT-CODE-EXECUTION", "IMPACT-DATA-DISCLOSURE"]),
    "SRF": (["SURF-API-REST", "SURF-FILE-UPLOAD", "SURF-FILE-RETRIEVAL", "SURF-FILE-PROCESSING"], ["RC-INPUT-HANDLING", "RC-PARSER-DIFFERENTIAL", "RC-FILE-IDENTITY"], ["IMPACT-DATA-DISCLOSURE", "IMPACT-CODE-EXECUTION", "IMPACT-SERVICE-ABUSE"]),
    "BRW": (["SURF-WEB-UI", "SURF-BROWSER-PROTOCOL"], ["RC-TRUST-BOUNDARY", "RC-PARSER-DIFFERENTIAL"], ["IMPACT-BOUNDARY-BYPASS", "IMPACT-DATA-DISCLOSURE"]),
    "BL": (["SURF-WORKFLOW", "SURF-API-WORKFLOW"], ["RC-STATE-VALIDATION", "RC-RACE-ORDER"], ["IMPACT-BUSINESS-VALUE-LOSS", "IMPACT-BOUNDARY-BYPASS"]),
    "MIS": (["SURF-ADMIN-DEBUG", "SURF-CLOUD-STORAGE", "SURF-WEB-UI"], ["RC-CONFIGURATION", "RC-TRUST-BOUNDARY"], ["IMPACT-DATA-DISCLOSURE", "IMPACT-SERVICE-ABUSE"]),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TaxonomyRegistry:
    def __init__(self, store: Store):
        self.store = store

    def seed_default(self) -> dict[str, object]:
        with self.store._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT taxonomy_version FROM taxonomy_versions WHERE taxonomy_version = ?",
                (TAXONOMY_VERSION,),
            ).fetchone()
            if existing is not None:
                return {"taxonomy_version": TAXONOMY_VERSION, "created": False}
            now = _now()
            connection.execute(
                "INSERT INTO taxonomy_versions (taxonomy_version, status, description, created_at) "
                "VALUES (?, 'ACTIVE', ?, ?)",
                (
                    TAXONOMY_VERSION,
                    "Multidimensional taxonomy: vulnerability class, attack surface, root cause, impact.",
                    now,
                ),
            )
            rows = []
            for entry_id, family, name, description in CLASSES:
                rows.append(
                    (
                        entry_id,
                        TAXONOMY_VERSION,
                        "VULNERABILITY_CLASS",
                        family,
                        None,
                        name,
                        description,
                        "ACTIVE",
                        None,
                        json.dumps(["v0.7 RA17", "v0.8 HE/SHE", "coverage proposal"]),
                        json.dumps({"source_status": "REFERENCE_RECORDED"}),
                        now,
                    )
                )
            for entry_id, name in SURFACES:
                rows.append(
                    (
                        entry_id,
                        TAXONOMY_VERSION,
                        "ATTACK_SURFACE",
                        None,
                        None,
                        name,
                        f"Attack surface: {name}",
                        "ACTIVE",
                        None,
                        json.dumps(["coverage proposal §3"]),
                        json.dumps({"source_status": "REFERENCE_RECORDED"}),
                        now,
                    )
                )
            for entry_id, name in ROOT_CAUSES:
                rows.append(
                    (
                        entry_id,
                        TAXONOMY_VERSION,
                        "ROOT_CAUSE",
                        None,
                        None,
                        name,
                        f"Root cause: {name}",
                        "ACTIVE",
                        None,
                        json.dumps(["coverage proposal §3"]),
                        json.dumps({"source_status": "REFERENCE_RECORDED"}),
                        now,
                    )
                )
            for entry_id, name in IMPACTS:
                rows.append(
                    (
                        entry_id,
                        TAXONOMY_VERSION,
                        "IMPACT",
                        None,
                        None,
                        name,
                        f"Impact: {name}",
                        "ACTIVE",
                        None,
                        json.dumps(["coverage proposal §3"]),
                        json.dumps({"source_status": "REFERENCE_RECORDED"}),
                        now,
                    )
                )
            connection.executemany(
                """
                INSERT INTO taxonomy_entries
                    (entry_id, taxonomy_version, dimension, family_id, parent_id,
                     name, description, lifecycle_status, alias_of,
                     source_refs_json, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            for old_id, new_id in API_MIGRATIONS.items():
                connection.execute(
                    """
                    INSERT INTO taxonomy_migrations
                        (migration_id, taxonomy_version, old_id, new_id, reason, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        TAXONOMY_VERSION,
                        old_id,
                        new_id,
                        "API is an attack surface, not a vulnerability family; legacy proposal identifier mapped to surface.",
                        now,
                    ),
                )

            for entry_id, family, name, description in CLASSES:
                surfaces, roots, impacts = FAMILY_RELATIONS[family]
                for target, relation_type in [
                    *[(item, "CLASS_SURFACE") for item in surfaces],
                    *[(item, "CLASS_ROOT_CAUSE") for item in roots],
                    *[(item, "CLASS_IMPACT") for item in impacts],
                ]:
                    connection.execute(
                        """
                        INSERT OR IGNORE INTO taxonomy_relations
                            (relation_id, taxonomy_version, source_id, target_id,
                             relation_type, provenance, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            str(uuid.uuid4()), TAXONOMY_VERSION, entry_id, target,
                            relation_type, "family relationship seed", now,
                        ),
                    )
        return {"taxonomy_version": TAXONOMY_VERSION, "created": True}

    def list_entries(
        self,
        *,
        dimension: str | None = None,
        family_id: str | None = None,
        taxonomy_version: int = TAXONOMY_VERSION,
    ) -> list[dict[str, object]]:
        if dimension is not None and dimension not in DIMENSIONS:
            raise ValueError("Unknown taxonomy dimension")
        query = "SELECT * FROM taxonomy_entries WHERE taxonomy_version = ?"
        params: list[object] = [taxonomy_version]
        if dimension is not None:
            query += " AND dimension = ?"
            params.append(dimension)
        if family_id is not None:
            query += " AND family_id = ?"
            params.append(family_id)
        query += " ORDER BY dimension, entry_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def get_entry(
        self, entry_id: str, taxonomy_version: int = TAXONOMY_VERSION
    ) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM taxonomy_entries WHERE entry_id = ? "
                "AND taxonomy_version = ?",
                (entry_id, taxonomy_version),
            ).fetchone()
        return dict(row) if row is not None else None

    def resolve_entry(
        self, entry_id: str, taxonomy_version: int = TAXONOMY_VERSION
    ) -> dict[str, object] | None:
        direct = self.get_entry(entry_id, taxonomy_version)
        if direct is not None:
            # A retired entry that names a canonical replacement resolves to it,
            # so a historical citation keeps its meaning after the rename. An
            # active entry resolves to itself even if a migration row exists,
            # because a recorded migration alone must not silently redirect a
            # live identifier (DDR-02: applying an alias also retires the entry).
            alias = direct.get("alias_of")
            if alias and str(direct.get("lifecycle_status", "ACTIVE")) != "ACTIVE":
                canonical = self.get_entry(str(alias), taxonomy_version)
                if canonical is not None:
                    return {**canonical, "resolved_from": entry_id}
            return direct
        with self.store._connect() as connection:
            migration = connection.execute(
                "SELECT new_id FROM taxonomy_migrations WHERE old_id = ? "
                "AND taxonomy_version = ? ORDER BY created_at DESC LIMIT 1",
                (entry_id, taxonomy_version),
            ).fetchone()
        if migration is None:
            return None
        resolved = self.get_entry(str(migration["new_id"]), taxonomy_version)
        if resolved is None:
            return None
        return {**resolved, "resolved_from": entry_id}

    def add_migration(
        self,
        old_id: str,
        new_id: str,
        *,
        reason: str,
        taxonomy_version: int = TAXONOMY_VERSION,
    ) -> dict[str, object]:
        if not reason.strip():
            raise ValueError("Taxonomy migration requires a reason")
        if self.get_entry(new_id, taxonomy_version) is None:
            raise ValueError("Migration target taxonomy entry does not exist")
        migration_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO taxonomy_migrations
                    (migration_id, taxonomy_version, old_id, new_id, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (migration_id, taxonomy_version, old_id, new_id, reason.strip(), _now()),
            )
        return {"migration_id": migration_id, "old_id": old_id, "new_id": new_id}

    def classify_entity(
        self,
        engagement_id: str,
        *,
        entity_type: str,
        entity_id: str,
        entry_ids: list[str],
        provenance: str,
    ) -> list[dict[str, object]]:
        if not entity_type.strip() or not entity_id.strip() or not provenance.strip():
            raise ValueError("Classification requires entity and provenance")
        if not entry_ids:
            raise ValueError("Classification requires at least one taxonomy entry")
        with self.store._connect(immediate=True) as connection:
            if connection.execute(
                "SELECT 1 FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone() is None:
                raise ValueError("Classification Engagement does not exist")
            resolved = []
            for entry_id in entry_ids:
                row = connection.execute(
                    "SELECT * FROM taxonomy_entries WHERE entry_id = ? "
                    "AND taxonomy_version = ?",
                    (entry_id, TAXONOMY_VERSION),
                ).fetchone()
                if row is None:
                    migration = connection.execute(
                        "SELECT new_id FROM taxonomy_migrations WHERE old_id = ? "
                        "AND taxonomy_version = ? ORDER BY created_at DESC LIMIT 1",
                        (entry_id, TAXONOMY_VERSION),
                    ).fetchone()
                    if migration is None:
                        raise ValueError(f"Unknown taxonomy entry: {entry_id}")
                    row = connection.execute(
                        "SELECT * FROM taxonomy_entries WHERE entry_id = ? "
                        "AND taxonomy_version = ?",
                        (migration["new_id"], TAXONOMY_VERSION),
                    ).fetchone()
                if row is None:
                    raise ValueError(f"Unknown taxonomy entry: {entry_id}")
                resolved.append(row)
            created = []
            now = _now()
            for row in resolved:
                existing = connection.execute(
                    "SELECT * FROM entity_taxonomy WHERE engagement_id = ? "
                    "AND entity_type = ? AND entity_id = ? AND entry_id = ? "
                    "AND taxonomy_version = ?",
                    (
                        engagement_id,
                        entity_type,
                        entity_id,
                        row["entry_id"],
                        TAXONOMY_VERSION,
                    ),
                ).fetchone()
                if existing is not None:
                    created.append({**dict(existing), "duplicate": True})
                    continue
                classification_id = str(uuid.uuid4())
                connection.execute(
                    """
                    INSERT INTO entity_taxonomy
                        (classification_id, engagement_id, entity_type, entity_id,
                         entry_id, taxonomy_version, dimension, provenance, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        classification_id,
                        engagement_id,
                        entity_type,
                        entity_id,
                        row["entry_id"],
                        TAXONOMY_VERSION,
                        row["dimension"],
                        provenance,
                        now,
                    ),
                )
                created.append(
                    {
                        "classification_id": classification_id,
                        "entry_id": row["entry_id"],
                        "dimension": row["dimension"],
                        "duplicate": False,
                    }
                )
        return created

    def relations(
        self,
        entry_id: str,
        *,
        relation_type: str | None = None,
        taxonomy_version: int = TAXONOMY_VERSION,
    ) -> list[dict[str, object]]:
        query = (
            "SELECT * FROM taxonomy_relations WHERE taxonomy_version = ? "
            "AND source_id = ?"
        )
        params: list[object] = [taxonomy_version, entry_id]
        if relation_type is not None:
            query += " AND relation_type = ?"
            params.append(relation_type)
        query += " ORDER BY target_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def classes_for_related_entry(
        self,
        entry_id: str,
        *,
        taxonomy_version: int = TAXONOMY_VERSION,
    ) -> list[str]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT source_id FROM taxonomy_relations WHERE taxonomy_version = ? "
                "AND target_id = ? ORDER BY source_id",
                (taxonomy_version, entry_id),
            ).fetchall()
        return [str(row["source_id"]) for row in rows]

    def get_classifications(
        self, engagement_id: str, *, entity_type: str | None = None,
        entity_id: str | None = None
    ) -> list[dict[str, object]]:
        query = "SELECT * FROM entity_taxonomy WHERE engagement_id = ?"
        params: list[object] = [engagement_id]
        if entity_type is not None:
            query += " AND entity_type = ?"
            params.append(entity_type)
        if entity_id is not None:
            query += " AND entity_id = ?"
            params.append(entity_id)
        query += " ORDER BY created_at, classification_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]
