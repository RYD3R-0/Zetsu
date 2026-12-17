"""Structured, versioned, versioned Playbook registry and lifecycle."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone

from research_core.store import Store
from research_core.taxonomy import TAXONOMY_VERSION, TaxonomyRegistry

PLAYBOOK_STATUSES = {
    "DRAFT", "PROPOSED", "REVIEWED", "APPROVED", "DEPRECATED", "SUPERSEDED"
}
TRANSITIONS = {
    "DRAFT": {"PROPOSED", "SUPERSEDED"},
    "PROPOSED": {"REVIEWED", "SUPERSEDED"},
    "REVIEWED": {"APPROVED", "SUPERSEDED"},
    "APPROVED": {"DEPRECATED", "SUPERSEDED"},
    "DEPRECATED": {"SUPERSEDED"},
    "SUPERSEDED": set(),
}
SOURCES = [
    ("SRC-OWASP-WSTG", "OWASP Web Security Testing Guide", "https://owasp.org/www-project-web-security-testing-guide/stable/", "OWASP", "REFERENCE_RECORDED", "HIGH"),
    ("SRC-PORTSWIGGER-ACADEMY", "PortSwigger Web Security Academy", "https://portswigger.net/web-security", "PortSwigger", "REFERENCE_RECORDED", "HIGH"),
    ("SRC-OWASP-API", "OWASP API Security Project", "https://owasp.org/www-project-api-security/", "OWASP", "REFERENCE_RECORDED", "HIGH"),
    ("SRC-IETF-RFC", "IETF RFCs and protocol specifications", "https://www.rfc-editor.org/", "IETF", "REFERENCE_RECORDED", "HIGH"),
    ("SRC-GRAPHQL-SECURITY", "GraphQL Security Guidance", "https://graphql.org/learn/security/", "GraphQL Foundation", "REFERENCE_RECORDED", "HIGH"),
    ("SRC-MITRE-CWE", "MITRE CWE", "https://cwe.mitre.org/", "MITRE", "REFERENCE_RECORDED", "HIGH"),
    ("SRC-MITRE-CAPEC", "MITRE CAPEC", "https://capec.mitre.org/", "MITRE", "REFERENCE_RECORDED", "HIGH"),
    ("SRC-OWASP-ASVS", "OWASP ASVS", "https://owasp.org/www-project-application-security-verification-standard/", "OWASP", "REFERENCE_RECORDED", "HIGH"),
    ("SRC-OWASP-CHEATSHEETS", "OWASP Cheat Sheet Series", "https://cheatsheetseries.owasp.org/", "OWASP", "REFERENCE_RECORDED", "HIGH"),
]
# Content columns collectively form the immutable, hashable version content.
CONTENT_FIELDS = [
    "title", "description", "vulnerability_class_ids", "attack_surface_ids",
    "root_cause_ids", "impact_ids", "applicability", "preconditions",
    "security_objective", "research_questions", "hypothesis_patterns",
    "indicators", "methodology", "expected_observations",
    "evidence_requirements", "positive_conditions", "negative_conditions",
    "invalid_conditions", "false_positive_checks", "required_capabilities",
    "safety", "stop_conditions", "dependencies", "conflicts", "sources",
    "provenance",
]
GUIDANCE_FIELDS = [
    "security_objective", "preconditions", "research_questions",
    "hypothesis_patterns", "indicators", "methodology",
    "expected_observations", "evidence_requirements", "positive_conditions",
    "negative_conditions", "invalid_conditions", "false_positive_checks",
    "required_capabilities", "safety", "stop_conditions", "sources",
]


def guidance_for(content: dict[str, object]) -> dict[str, object]:
    return {key: content.get(key) for key in GUIDANCE_FIELDS}


COLUMN_MAP = {
    "title": "title", "description": "description",
    "vulnerability_class_ids": "vulnerability_class_ids_json",
    "attack_surface_ids": "attack_surface_ids_json",
    "root_cause_ids": "root_cause_ids_json",
    "impact_ids": "impact_ids_json",
    "applicability": "applicability_json",
    "preconditions": "preconditions_json",
    "security_objective": "security_objective",
    "research_questions": "research_questions_json",
    "hypothesis_patterns": "hypothesis_patterns_json",
    "indicators": "indicators_json", "methodology": "methodology_json",
    "expected_observations": "expected_observations_json",
    "evidence_requirements": "evidence_requirements_json",
    "positive_conditions": "positive_conditions_json",
    "negative_conditions": "negative_conditions_json",
    "invalid_conditions": "invalid_conditions_json",
    "false_positive_checks": "false_positive_checks_json",
    "required_capabilities": "required_capabilities_json",
    "safety": "safety_json", "stop_conditions": "stop_conditions_json",
    "dependencies": "dependencies_json", "conflicts": "conflicts_json",
    "sources": "sources_json", "provenance": "provenance_json",
}
JSON_FIELDS = {
    key for key, column in COLUMN_MAP.items() if column.endswith("_json")
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


_PROHIBITED_GLOBAL_KEYS = {
    "engagement_id", "investigation_id", "hypothesis_id", "evidence_id",
    "evidence_ids", "cookie", "set_cookie", "access_token", "refresh_token",
    "password", "secret", "api_key", "raw_evidence", "target_host",
    "target_origin",
}


def _reject_target_specific_data(value: object, path: str = "") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = str(key).strip().lower()
            if normalized in _PROHIBITED_GLOBAL_KEYS:
                raise ValueError(
                    "Global Playbooks cannot contain Engagement-specific field: "
                    f"{path}{key}"
                )
            _reject_target_specific_data(item, f"{path}{key}.")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _reject_target_specific_data(item, f"{path}{index}.")


def canonical_content(content: dict[str, object]) -> str:
    selected = {key: content.get(key) for key in CONTENT_FIELDS}
    return json.dumps(selected, sort_keys=True, separators=(",", ":"))


def content_hash(content: dict[str, object]) -> str:
    return hashlib.sha256(canonical_content(content).encode("utf-8")).hexdigest()


def playbook_plan_instructions(guidance: list[dict[str, object]]) -> dict[str, object]:
    """Translate approved playbook guidance into explicit plan instructions.

    ``order`` is unique and contiguous across the whole plan, not per Playbook.
    """
    steps = []
    acceptance = []
    evidence = []
    order = 0
    for item in guidance:
        playbook_id = str(item.get("playbook_id", ""))
        version = item.get("version")
        details = item.get("guidance", {}) if isinstance(item.get("guidance"), dict) else {}
        methodology = details.get("methodology") or []
        if isinstance(methodology, str):
            methodology = [methodology]
        for step in methodology:
            order += 1
            steps.append(
                {
                    "order": order,
                    "playbook_id": playbook_id,
                    "version": version,
                    "instruction": str(step),
                    "authorization": "POLICY_AND_EXECUTION_ENGINE_REQUIRED",
                }
            )
        acceptance.append(
            {
                "playbook_id": playbook_id,
                "version": version,
                "positive": details.get("positive_conditions"),
                "negative": details.get("negative_conditions"),
                "invalid": details.get("invalid_conditions"),
                "false_positive_checks": details.get("false_positive_checks"),
            }
        )
        evidence.extend(details.get("evidence_requirements") or [])
    return {
        "steps": steps,
        "acceptance": acceptance,
        "evidence_requirements": evidence,
        "advisory_only": True,
        "execution_authorized": False,
    }


class PlaybookRegistry:
    def __init__(self, store: Store):
        self.store = store
        self.taxonomy = TaxonomyRegistry(store)

    def seed_sources(self) -> list[dict[str, object]]:
        with self.store._connect(immediate=True) as connection:
            for source_id, title, url, publisher, status, quality in SOURCES:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO playbook_sources
                        (source_id, title, url, publisher, source_type,
                         verification_status, quality, external_access, notes, created_at)
                    VALUES (?, ?, ?, ?, 'REFERENCE_DOCUMENTATION', ?, ?, 0, ?, ?)
                    """,
                    (
                        source_id, title, url, publisher, status, quality,
                        "Canonical reference recorded only; no Mock-Only fetch, scrape, or content review.",
                        _now(),
                    ),
                )
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM playbook_sources ORDER BY source_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def list_sources(self) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM playbook_sources ORDER BY source_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def add_source_snapshot(
        self,
        *,
        source_id: str,
        version: str,
        section: str,
        content: str,
        review_state: str = "UNREVIEWED",
        provenance: str = "",
        retrieved_at: str | None = None,
    ) -> dict[str, object]:
        """Store a local source snapshot; never fetches external content."""
        if not content.strip() or not version.strip():
            raise ValueError("Source snapshot requires content and version")
        if review_state not in {"UNREVIEWED", "REVIEWED", "REJECTED"}:
            raise ValueError("Unsupported source snapshot review state")
        with self.store._connect() as connection:
            if connection.execute(
                "SELECT 1 FROM playbook_sources WHERE source_id = ?",
                (source_id,),
            ).fetchone() is None:
                raise ValueError("Source is not registered")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        snapshot_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO playbook_source_snapshots
                    (snapshot_id, source_id, version, section, content,
                     content_sha256, retrieved_at, review_state, provenance,
                     created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    source_id,
                    version.strip(),
                    section.strip(),
                    content,
                    digest,
                    retrieved_at or _now(),
                    review_state,
                    provenance or "local-source-snapshot",
                    _now(),
                ),
            )
            row = connection.execute(
                "SELECT * FROM playbook_source_snapshots "
                "WHERE source_id = ? AND version = ? AND section = ? "
                "AND content_sha256 = ?",
                (source_id, version.strip(), section.strip(), digest),
            ).fetchone()
        return dict(row) if row is not None else {}

    def list_source_snapshots(self, source_id: str | None = None) -> list[dict[str, object]]:
        query = "SELECT * FROM playbook_source_snapshots"
        params: tuple[object, ...] = ()
        if source_id is not None:
            query += " WHERE source_id = ?"
            params = (source_id,)
        query += " ORDER BY created_at, snapshot_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def source_quality_report(self) -> dict[str, object]:
        sources = self.list_sources()
        snapshots = self.list_source_snapshots()
        return {
            "sources": len(sources),
            "snapshots": len(snapshots),
            "reviewed_snapshots": sum(
                1 for item in snapshots if item["review_state"] == "REVIEWED"
            ),
            "external_access": any(
                bool(item["external_access"]) for item in sources
            ),
            "sources_without_snapshot": [
                item["source_id"]
                for item in sources
                if not any(
                    snapshot["source_id"] == item["source_id"]
                    for snapshot in snapshots
                )
            ],
        }

    def _validation_context(self, connection) -> dict[str, object]:
        """Load the lookup sets validation needs in one connection.

        Bulk seeding used to open a fresh SQLite connection for every taxonomy
        reference and source check — hundreds of connects per system build.
        Loading the small reference tables once makes the same checks cheap
        without changing their results.
        """
        taxonomy_entries = {
            str(row["entry_id"]): dict(row)
            for row in connection.execute(
                "SELECT * FROM taxonomy_entries WHERE taxonomy_version = ?",
                (TAXONOMY_VERSION,),
            ).fetchall()
        }
        migrations: dict[str, str] = {}
        for row in connection.execute(
            "SELECT old_id, new_id FROM taxonomy_migrations "
            "WHERE taxonomy_version = ? ORDER BY created_at ASC",
            (TAXONOMY_VERSION,),
        ).fetchall():
            migrations[str(row["old_id"])] = str(row["new_id"])
        return {
            "taxonomy_entries": taxonomy_entries,
            "migrations": migrations,
            "known_sources": {
                str(row["source_id"])
                for row in connection.execute(
                    "SELECT source_id FROM playbook_sources"
                ).fetchall()
            },
            "known_snapshots": {
                str(row["content_sha256"])
                for row in connection.execute(
                    "SELECT content_sha256 FROM playbook_source_snapshots"
                ).fetchall()
            },
        }

    def _resolve_with_context(
        self, entry_id: str, context: dict[str, object]
    ) -> dict[str, object] | None:
        entries = context["taxonomy_entries"]
        direct = entries.get(str(entry_id))
        if direct is not None:
            alias = direct.get("alias_of")
            if alias and str(direct.get("lifecycle_status", "ACTIVE")) != "ACTIVE":
                canonical = entries.get(str(alias))
                if canonical is not None:
                    return {**canonical, "resolved_from": entry_id}
            return direct
        new_id = context["migrations"].get(str(entry_id))
        if not new_id:
            return None
        resolved = entries.get(new_id)
        if resolved is None:
            return None
        return {**resolved, "resolved_from": entry_id}

    def _validate(
        self, content: dict[str, object], *, context: dict[str, object] | None = None
    ) -> None:
        missing = [key for key in CONTENT_FIELDS if key not in content]
        if missing:
            raise ValueError("Playbook missing fields: " + ", ".join(missing))
        if not str(content.get("title", "")).strip():
            raise ValueError("Playbook title is required")
        if not str(content.get("description", "")).strip():
            raise ValueError("Playbook description is required")
        for key, dimension in (
            ("vulnerability_class_ids", "VULNERABILITY_CLASS"),
            ("attack_surface_ids", "ATTACK_SURFACE"),
            ("root_cause_ids", "ROOT_CAUSE"),
            ("impact_ids", "IMPACT"),
        ):
            values = content.get(key)
            if not isinstance(values, list):
                raise ValueError(f"{key} must be a list")
            for entry_id in values:
                entry = (
                    self._resolve_with_context(str(entry_id), context)
                    if context is not None
                    else self.taxonomy.resolve_entry(str(entry_id))
                )
                if entry is None or entry["dimension"] != dimension:
                    raise ValueError(f"Invalid {key} taxonomy reference: {entry_id}")
        if not isinstance(content.get("applicability"), dict):
            raise ValueError("Playbook applicability must be an object")
        if not isinstance(content.get("provenance"), dict):
            raise ValueError("Playbook provenance must be an object")
        if not isinstance(content.get("safety"), dict):
            raise ValueError("Playbook safety must be an object")
        _reject_target_specific_data(content)
        sources = content.get("sources")
        if not isinstance(sources, list):
            raise ValueError("Playbook sources must be a list")
        if context is not None:
            known_sources = context["known_sources"]
            known_snapshots = context["known_snapshots"]
            for source in sources:
                if not isinstance(source, dict) or not source.get("reference"):
                    raise ValueError("Every Playbook source requires a reference")
                source_id = str(source.get("source_id", "")).strip()
                if source_id and source_id not in known_sources:
                    raise ValueError(
                        f"Playbook source is not registered: {source_id}"
                    )
                snapshot_hash = str(source.get("content_sha256", "")).strip()
                if snapshot_hash and snapshot_hash not in known_snapshots:
                    raise ValueError(
                        "Playbook source snapshot hash is not present locally"
                    )
            return
        with self.store._connect() as connection:
            known_sources = {
                row["source_id"]
                for row in connection.execute(
                    "SELECT source_id FROM playbook_sources"
                ).fetchall()
            }
            known_snapshots = {
                row["content_sha256"]
                for row in connection.execute(
                    "SELECT content_sha256 FROM playbook_source_snapshots"
                ).fetchall()
            }
        for source in sources:
            if not isinstance(source, dict) or not source.get("reference"):
                raise ValueError("Every Playbook source requires a reference")
            source_id = str(source.get("source_id", "")).strip()
            if source_id and source_id not in known_sources:
                raise ValueError(
                    f"Playbook source is not registered: {source_id}"
                )
            snapshot_hash = str(source.get("content_sha256", "")).strip()
            if snapshot_hash and snapshot_hash not in known_snapshots:
                raise ValueError(
                    "Playbook source snapshot hash is not present locally"
                )

    def _create_candidates(self, candidates, *, actor: str) -> list[str]:
        """Create a batch of initial DRAFT playbooks on one transaction.

        Semantics match calling ``create`` for each candidate: an existing
        playbook id is skipped, a duplicate content hash is refused, and the
        same structural/source/taxonomy validation applies.
        """
        created: list[str] = []
        with self.store._connect(immediate=True) as connection:
            context = self._validation_context(connection)
            existing_ids = {
                str(row["playbook_id"])
                for row in connection.execute(
                    "SELECT playbook_id FROM playbooks"
                ).fetchall()
            }
            existing_hashes = {
                str(row["content_hash"]): (str(row["playbook_id"]), row["version"])
                for row in connection.execute(
                    "SELECT playbook_id, version, content_hash "
                    "FROM playbook_versions"
                ).fetchall()
            }
            for playbook_id, content in candidates:
                if playbook_id in existing_ids:
                    continue
                if not str(playbook_id).strip() or not actor.strip():
                    raise ValueError("Playbook ID and actor are required")
                self._validate(content, context=context)
                digest = content_hash(content)
                if digest in existing_hashes:
                    duplicate_id, duplicate_version = existing_hashes[digest]
                    raise ValueError(
                        "Duplicate Playbook content already exists at "
                        f"{duplicate_id} v{duplicate_version}"
                    )
                now = _now()
                connection.execute(
                    "INSERT INTO playbooks (playbook_id, created_at, updated_at) "
                    "VALUES (?, ?, ?)",
                    (playbook_id, now, now),
                )
                self._insert_version(
                    connection, playbook_id, 1, "DRAFT", content, digest, now
                )
                existing_ids.add(playbook_id)
                existing_hashes[digest] = (playbook_id, 1)
                created.append(playbook_id)
        return created

    def _reject_duplicate_content(self, digest: str, *, playbook_id: str | None = None) -> None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT playbook_id, version FROM playbook_versions "
                "WHERE content_hash = ? AND playbook_id != ? LIMIT 1",
                (digest, playbook_id or ""),
            ).fetchone()
        if row is not None:
            raise ValueError(
                "Duplicate Playbook content already exists at "
                f"{row['playbook_id']} v{row['version']}"
            )

    def create(
        self,
        playbook_id: str,
        content: dict[str, object],
        *,
        actor: str,
        status: str = "DRAFT",
    ) -> dict[str, object]:
        if status not in {"DRAFT", "PROPOSED"}:
            raise ValueError("New Playbooks may only start as DRAFT or PROPOSED")
        if not playbook_id.strip() or not actor.strip():
            raise ValueError("Playbook ID and actor are required")
        self._validate(content)
        with self.store._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT 1 FROM playbooks WHERE playbook_id = ?", (playbook_id,)
            ).fetchone()
            if existing is not None:
                raise ValueError("Playbook already exists; create a new immutable version")
            now = _now()
            connection.execute(
                "INSERT INTO playbooks (playbook_id, created_at, updated_at) VALUES (?, ?, ?)",
                (playbook_id, now, now),
            )
            version = 1
            digest = content_hash(content)
            self._reject_duplicate_content(digest)
            self._insert_version(
                connection, playbook_id, version, status, content, digest, now
            )
        return self.get_version(playbook_id, version) or {}

    def add_version(
        self,
        playbook_id: str,
        content: dict[str, object],
        *,
        actor: str,
        status: str = "DRAFT",
    ) -> dict[str, object]:
        if status not in {"DRAFT", "PROPOSED"}:
            raise ValueError("New Playbook versions may only start as DRAFT or PROPOSED")
        self._validate(content)
        with self.store._connect(immediate=True) as connection:
            if connection.execute(
                "SELECT 1 FROM playbooks WHERE playbook_id = ?", (playbook_id,)
            ).fetchone() is None:
                raise KeyError("Playbook does not exist")
            row = connection.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM playbook_versions "
                "WHERE playbook_id = ?",
                (playbook_id,),
            ).fetchone()
            version = int(row["version"]) + 1
            now = _now()
            digest = content_hash(content)
            latest = connection.execute(
                "SELECT content_hash FROM playbook_versions "
                "WHERE playbook_id = ? ORDER BY version DESC LIMIT 1",
                (playbook_id,),
            ).fetchone()
            if latest is not None and str(latest["content_hash"]) == digest:
                raise ValueError("New Playbook version must change structured content")
            self._reject_duplicate_content(digest, playbook_id=playbook_id)
            self._insert_version(
                connection, playbook_id, version, status, content, digest, now
            )
            connection.execute(
                "UPDATE playbooks SET updated_at = ? WHERE playbook_id = ?",
                (now, playbook_id),
            )
        return self.get_version(playbook_id, version) or {}

    def _insert_version(
        self,
        connection,
        playbook_id: str,
        version: int,
        status: str,
        content: dict[str, object],
        digest: str,
        now: str,
    ) -> None:
        values = []
        for key in CONTENT_FIELDS:
            value = content[key]
            values.append(
                json.dumps(value, sort_keys=True) if key in JSON_FIELDS else value
            )
        columns = ["playbook_id", "version", "status"] + [
            COLUMN_MAP[key] for key in CONTENT_FIELDS
        ] + ["content_hash", "schema_version", "created_at"]
        placeholders = ", ".join("?" for _ in columns)
        connection.execute(
            f"INSERT INTO playbook_versions ({', '.join(columns)}) VALUES ({placeholders})",
            (playbook_id, version, status, *values, digest, 1, now),
        )

    def get_version(
        self, playbook_id: str, version: int
    ) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM playbook_versions WHERE playbook_id = ? AND version = ?",
                (playbook_id, version),
            ).fetchone()
        if row is None:
            return None
        return self._decode(row)

    def _decode(self, row) -> dict[str, object]:
        result = dict(row)
        for key, column in COLUMN_MAP.items():
            if column.endswith("_json"):
                result[key] = json.loads(str(result.pop(column)))
            else:
                result[key] = result.pop(column)
        result["integrity_ok"] = (
            content_hash(result) == str(result.get("content_hash"))
        )
        return result

    def latest_version(self, playbook_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM playbook_versions WHERE playbook_id = ? "
                "ORDER BY version DESC LIMIT 1",
                (playbook_id,),
            ).fetchone()
        return self._decode(row) if row is not None else None

    def list_versions(self, playbook_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM playbook_versions WHERE playbook_id = ? "
                "ORDER BY version",
                (playbook_id,),
            ).fetchall()
        return [self._decode(row) for row in rows]

    def compare_versions(
        self, playbook_id: str, from_version: int, to_version: int
    ) -> dict[str, object]:
        left = self.get_version(playbook_id, from_version)
        right = self.get_version(playbook_id, to_version)
        if left is None or right is None:
            raise KeyError("Playbook version does not exist")
        changes = {}
        for field in CONTENT_FIELDS:
            if left.get(field) != right.get(field):
                changes[field] = {
                    "from": left.get(field),
                    "to": right.get(field),
                }
        return {
            "playbook_id": playbook_id,
            "from_version": from_version,
            "to_version": to_version,
            "changed_fields": sorted(changes),
            "changes": changes,
            "from_hash": left["content_hash"],
            "to_hash": right["content_hash"],
        }

    def list_playbooks(self) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                """
                SELECT version.*
                FROM playbook_versions AS version
                JOIN (
                    SELECT playbook_id, MAX(version) AS version
                    FROM playbook_versions GROUP BY playbook_id
                ) AS latest
                  ON version.playbook_id = latest.playbook_id
                 AND version.version = latest.version
                ORDER BY version.playbook_id
                """
            ).fetchall()
        return [self._decode(row) for row in rows]

    def transition(
        self,
        playbook_id: str,
        version: int,
        to_status: str,
        *,
        actor: str,
        role: str,
        rationale: str,
    ) -> dict[str, object]:
        if to_status not in PLAYBOOK_STATUSES:
            raise ValueError("Unknown Playbook status")
        if not actor.strip() or not role.strip() or not rationale.strip():
            raise ValueError("Playbook transition requires actor, role, and rationale")
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM playbook_versions WHERE playbook_id = ? AND version = ?",
                (playbook_id, version),
            ).fetchone()
            if row is None:
                raise KeyError("Playbook version does not exist")
            decoded = self._decode(row)
            if to_status in {"REVIEWED", "APPROVED"} and not decoded["integrity_ok"]:
                raise ValueError("Playbook content integrity verification failed")
            current = str(row["status"])
            if to_status not in TRANSITIONS.get(current, set()):
                raise ValueError(f"Playbook transition {current} -> {to_status} is not permitted")
            if to_status in {"APPROVED", "DEPRECATED"} and role != "APPROVER":
                raise ValueError("Only a human APPROVER may approve or deprecate a Playbook")
            if role in {"RA18", "LEARNING", "METHODOLOGY_RESEARCH", "LEARNING_SYSTEM"}:
                raise ValueError("Research and Learning cannot approve or promote Playbooks")
            now = _now()
            connection.execute(
                "UPDATE playbook_versions SET status = ? WHERE playbook_id = ? AND version = ?",
                (to_status, playbook_id, version),
            )
            connection.execute(
                """
                INSERT INTO playbook_reviews
                    (review_id, playbook_id, version, from_status, to_status,
                     reviewer, reviewer_role, rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()), playbook_id, version, current, to_status,
                    actor.strip(), role.strip(), rationale.strip(), now,
                ),
            )
        return self.get_version(playbook_id, version) or {}

    def reject(
        self,
        playbook_id: str,
        version: int,
        *,
        actor: str,
        role: str,
        rationale: str,
    ) -> dict[str, object]:
        if not actor.strip() or not role.strip() or not rationale.strip():
            raise ValueError("Playbook rejection requires actor, role, and rationale")
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT status FROM playbook_versions WHERE playbook_id = ? AND version = ?",
                (playbook_id, version),
            ).fetchone()
            if row is None:
                raise KeyError("Playbook version does not exist")
            current = str(row["status"])
            if current not in {"PROPOSED", "REVIEWED"}:
                raise ValueError("Only proposed/reviewed Playbooks may be rejected")
            connection.execute(
                """
                INSERT INTO playbook_reviews
                    (review_id, playbook_id, version, from_status, to_status,
                     reviewer, reviewer_role, rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()), playbook_id, version, current, current,
                    actor.strip(), role.strip(), rationale.strip(), _now(),
                ),
            )
        return self.get_version(playbook_id, version) or {}

    def reviews(self, playbook_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM playbook_reviews WHERE playbook_id = ? "
                "ORDER BY created_at, review_id",
                (playbook_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def trusted_versions(self) -> list[dict[str, object]]:
        return [
            item for item in self.list_playbooks()
            if item["status"] == "APPROVED" and item["integrity_ok"]
        ]

    def search(
        self,
        *,
        class_id: str | None = None,
        surface_id: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, object]]:
        result = []
        for item in self.list_playbooks():
            if class_id is not None and class_id not in item["vulnerability_class_ids"]:
                continue
            if surface_id is not None and surface_id not in item["attack_surface_ids"]:
                continue
            if status is not None and item["status"] != status:
                continue
            result.append(item)
        return result

    def select(
        self,
        engagement_id: str,
        *,
        classification_ids: list[str],
        technologies: list[str] | None = None,
        capabilities: list[str] | None = None,
        investigation_id: str | None = None,
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        technologies = [str(item).lower() for item in (technologies or [])]
        capabilities = [str(item) for item in (capabilities or [])]
        class_ids: set[str] = set()
        surface_ids: set[str] = set()
        missing = []
        for raw_id in classification_ids:
            entry = self.taxonomy.resolve_entry(str(raw_id))
            if entry is None:
                missing.append(f"unknown_classification:{raw_id}")
                continue
            if entry["dimension"] == "VULNERABILITY_CLASS":
                class_ids.add(str(entry["entry_id"]))
            elif entry["dimension"] == "ATTACK_SURFACE":
                surface_ids.add(str(entry["entry_id"]))
            else:
                missing.append(f"non_classification_dimension:{raw_id}")
        if not classification_ids:
            missing.append("classification_ids")
        elif not class_ids and not surface_ids:
            missing.append("no_valid_classification_ids")
        selected = []
        excluded = []
        for item in self.trusted_versions():
            class_match = bool(set(item["vulnerability_class_ids"]) & class_ids)
            surface_match = bool(set(item["attack_surface_ids"]) & surface_ids)
            if class_ids and not class_match:
                excluded.append(
                    {"playbook_id": item["playbook_id"], "reason": "class_mismatch"}
                )
                continue
            if surface_ids and not surface_match:
                excluded.append(
                    {"playbook_id": item["playbook_id"], "reason": "surface_mismatch"}
                )
                continue
            if not class_ids and not surface_ids:
                excluded.append(
                    {"playbook_id": item["playbook_id"], "reason": "classification_mismatch"}
                )
                continue
            techs = {
                str(tech).lower()
                for tech in item.get("applicability", {}).get("technologies", [])
            }
            tech_match = not techs or bool(techs & set(technologies))
            cap_required = set(item.get("required_capabilities", []))
            cap_match = not cap_required or cap_required.issubset(set(capabilities))
            if not tech_match:
                excluded.append(
                    {"playbook_id": item["playbook_id"], "reason": "technology_mismatch"}
                )
                continue
            if not cap_match:
                missing.extend(sorted(cap_required - set(capabilities)))
                excluded.append(
                    {"playbook_id": item["playbook_id"], "reason": "missing_capability"}
                )
                continue
            score = (
                (30 if class_match else 0)
                + (20 if surface_match else 0)
                + (10 if tech_match else 0)
                + (5 if item.get("status") == "APPROVED" else 0)
            )
            selected.append(
                {
                    "playbook_id": item["playbook_id"],
                    "version": item["version"],
                    "title": item["title"],
                    "content_hash": item["content_hash"],
                    "score": score,
                    "rationale": (
                        "approved trusted version matched the supplied taxonomy "
                        "classification and applicability"
                    ),
                    "advisory_only": True,
                    "execution_authorized": False,
                    "guidance": guidance_for(item),
                }
            )
        selected.sort(key=lambda item: (-item["score"], item["playbook_id"]))
        missing = sorted(set(missing))
        selection_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO playbook_selection_events
                    (selection_id, engagement_id, investigation_id, context_json,
                     selected_json, excluded_json, missing_context_json,
                     rationale_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    selection_id, engagement_id, investigation_id,
                    json.dumps(
                        {
                            "classification_ids": classification_ids,
                            "class_ids": sorted(class_ids),
                            "surface_ids": sorted(surface_ids),
                            "technologies": technologies,
                            "capabilities": capabilities,
                        },
                        sort_keys=True,
                    ),
                    json.dumps(selected, sort_keys=True),
                    json.dumps(excluded, sort_keys=True),
                    json.dumps(missing, sort_keys=True),
                    json.dumps(
                        {
                            "advisory_only": True,
                            "no_execution_authority": True,
                            "guidance_is_not_an_execution_predicate": True,
                        },
                        sort_keys=True,
                    ),
                    _now(),
                ),
            )
        return {
            "selection_id": selection_id,
            "engagement_id": engagement_id,
            "selected": selected,
            "excluded": excluded,
            "missing_context": missing,
            "advisory_only": True,
            "execution_authorized": False,
        }

    def list_selection_events(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM playbook_selection_events WHERE engagement_id = ? "
                "ORDER BY created_at, selection_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["context"] = json.loads(str(item.pop("context_json")))
            item["selected"] = json.loads(str(item.pop("selected_json")))
            item["excluded"] = json.loads(str(item.pop("excluded_json")))
            item["missing_context"] = json.loads(
                str(item.pop("missing_context_json"))
            )
            item["rationale"] = json.loads(str(item.pop("rationale_json")))
            result.append(item)
        return result

    def create_overlay(
        self,
        engagement_id: str,
        *,
        playbook_id: str,
        base_version: int,
        applicability: dict[str, object],
        observations: list[str],
        restrictions: list[str],
        investigation_refs: list[str],
        created_by: str,
    ) -> dict[str, object]:
        base = self.get_version(playbook_id, base_version)
        if base is None:
            raise KeyError("Overlay base Playbook version does not exist")
        if not base["integrity_ok"]:
            raise ValueError("Overlay base Playbook version failed integrity verification")
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        overlay_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO playbook_overlays
                    (overlay_id, engagement_id, playbook_id, base_version,
                     applicability_json, observations_json, restrictions_json,
                     investigation_refs_json, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    overlay_id, engagement_id, playbook_id, base_version,
                    json.dumps(applicability, sort_keys=True),
                    json.dumps(observations, sort_keys=True),
                    json.dumps(restrictions, sort_keys=True),
                    json.dumps(investigation_refs, sort_keys=True),
                    created_by, _now(),
                ),
            )
        return self.get_overlay(overlay_id, engagement_id) or {}

    def get_overlay(self, overlay_id: str, engagement_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM playbook_overlays WHERE overlay_id = ? AND engagement_id = ?",
                (overlay_id, engagement_id),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        for key in ("applicability", "observations", "restrictions", "investigation_refs"):
            result[key] = json.loads(str(result.pop(f"{key}_json")))
        return result

    def list_overlays(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT overlay_id FROM playbook_overlays WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [
            item for item in (
                self.get_overlay(str(row["overlay_id"]), engagement_id)
                for row in rows
            ) if item is not None
        ]

    def seed_initial_candidates(self) -> list[dict[str, object]]:
        self.seed_sources()
        candidates = [
            (
                "PB-AZ-01-IDOR",
                {
                    "title": "Object ownership boundary comparison",
                    "description": "Compare owning and alternate authenticated contexts against one object endpoint.",
                    "vulnerability_class_ids": ["AZ-01"],
                    "attack_surface_ids": ["SURF-API-REST"],
                    "root_cause_ids": ["RC-AUTHZ-OBJECT"],
                    "impact_ids": ["IMPACT-DATA-DISCLOSURE", "IMPACT-DATA-MODIFICATION"],
                    "applicability": {"technologies": ["rest", "json"], "feature_kinds": ["account", "object"]},
                    "preconditions": ["two authorized mock contexts", "same resource identifier"],
                    "security_objective": "Determine whether alternate contexts can access another owner's object.",
                    "research_questions": ["Does object authorization use the authenticated owner context?"],
                    "hypothesis_patterns": ["{method} {endpoint} must enforce object ownership."],
                    "indicators": ["object identifier in path", "alternate account context"],
                    "methodology": ["Baseline owner request", "Alternate principal request", "Compare owner and status"],
                    "expected_observations": ["Baseline owner record", "Alternate denied or owner mismatch"],
                    "evidence_requirements": ["baseline exchange", "alternate exchange", "identity/resource binding"],
                    "positive_conditions": {"alternate": "owner mismatch or unauthorized data"},
                    "negative_conditions": {"alternate": "denied or owner remains baseline"},
                    "invalid_conditions": ["missing baseline", "missing resource identity"],
                    "false_positive_checks": ["deterministic fixture", "no caching or shared representation"],
                    "required_capabilities": ["read_only_execution", "two_account_contexts"],
                    "safety": {"risk": "LOW", "approval_required": False, "mock_only": True},
                    "stop_conditions": ["policy deny", "missing context"],
                    "dependencies": [],
                    "conflicts": [],
                    "sources": [{"source_id": "SRC-OWASP-WSTG", "reference": "SRC-OWASP-WSTG", "verification": "REFERENCE_RECORDED", "external_access": False}],
                    "provenance": {"author": "phase0-seed", "status": "DRAFT_NOT_REVIEWED"},
                },
            ),
            (
                "PB-BL-01-WORKFLOW",
                {
                    "title": "Read-only workflow transition comparison",
                    "description": "Exercise valid and alternate-context mock workflow transitions.",
                    "vulnerability_class_ids": ["BL-01", "BL-06"],
                    "attack_surface_ids": ["SURF-WORKFLOW"],
                    "root_cause_ids": ["RC-STATE-VALIDATION"],
                    "impact_ids": ["IMPACT-BUSINESS-VALUE-LOSS", "IMPACT-BOUNDARY-BYPASS"],
                    "applicability": {"technologies": ["rest", "workflow"], "feature_kinds": ["workflow"]},
                    "preconditions": ["baseline state", "valid transition", "alternate context"],
                    "security_objective": "Determine whether invalid/cross-context transitions are accepted.",
                    "research_questions": ["Are workflow ordering and ownership enforced?"],
                    "hypothesis_patterns": ["{method} {endpoint} must reject invalid workflow transitions."],
                    "indicators": ["state transitions", "replay", "multi-step workflow"],
                    "methodology": ["Capture baseline state", "Apply valid transition", "Apply alternate/invalid transition", "Compare state"],
                    "expected_observations": ["Baseline state change", "Alternate rejected or state owner retained"],
                    "evidence_requirements": ["state before/after", "transition identity", "owner context"],
                    "positive_conditions": {"alternate": "invalid transition accepted"},
                    "negative_conditions": {"alternate": "invalid transition rejected"},
                    "invalid_conditions": ["missing baseline state"],
                    "false_positive_checks": ["deterministic state", "no async side effects"],
                    "required_capabilities": ["read_only_execution", "workflow_fixture"],
                    "safety": {"risk": "LOW", "approval_required": False, "mock_only": True},
                    "stop_conditions": ["state-changing live operation"],
                    "dependencies": [],
                    "conflicts": [],
                    "sources": [{"source_id": "SRC-OWASP-WSTG", "reference": "SRC-OWASP-WSTG", "verification": "REFERENCE_RECORDED", "external_access": False}],
                    "provenance": {"author": "phase0-seed", "status": "DRAFT_NOT_REVIEWED"},
                },
            ),
            (
                "PB-SRF-05-FILE-RETRIEVAL",
                {
                    "title": "Stored-file retrieval ownership comparison",
                    "description": "Compare stored-file retrieval across owning and alternate contexts.",
                    "vulnerability_class_ids": ["SRF-05"],
                    "attack_surface_ids": ["SURF-FILE-RETRIEVAL"],
                    "root_cause_ids": ["RC-FILE-IDENTITY", "RC-AUTHZ-OBJECT"],
                    "impact_ids": ["IMPACT-DATA-DISCLOSURE"],
                    "applicability": {"technologies": ["rest", "file"], "feature_kinds": ["file"]},
                    "preconditions": ["stored file identity", "two contexts"],
                    "security_objective": "Determine whether file identity and ownership are enforced.",
                    "research_questions": ["Can an alternate context retrieve another owner's stored file?"],
                    "hypothesis_patterns": ["{method} {endpoint} must keep files bound to the owner."],
                    "indicators": ["file identifier", "upload/retrieval endpoint"],
                    "methodology": ["Baseline owner retrieval", "Alternate retrieval", "Compare file owner/access"],
                    "expected_observations": ["Baseline owner file", "Alternate denied or cross-user flag"],
                    "evidence_requirements": ["baseline/alternate retrieval", "file owner", "file id"],
                    "positive_conditions": {"alternate": "cross-user access true"},
                    "negative_conditions": {"alternate": "denied or cross-user false"},
                    "invalid_conditions": ["missing file identity"],
                    "false_positive_checks": ["deterministic file fixture"],
                    "required_capabilities": ["read_only_execution", "file_fixture"],
                    "safety": {"risk": "LOW", "approval_required": False, "mock_only": True},
                    "stop_conditions": ["upload/processing live effect"],
                    "dependencies": [],
                    "conflicts": [],
                    "sources": [{"source_id": "SRC-OWASP-WSTG", "reference": "SRC-OWASP-WSTG", "verification": "REFERENCE_RECORDED", "external_access": False}],
                    "provenance": {"author": "phase0-seed", "status": "DRAFT_NOT_REVIEWED"},
                },
            ),
        ]
        self._create_candidates(candidates, actor="phase0-seed")
        self._create_candidates(class_seed_candidates(), actor="phase14-seed")
        return self.search(status="DRAFT")

    def import_sourced_playbooks(self, *, actor: str = "sourced-import") -> dict[str, object]:
        """Create sourced playbooks as DRAFT from *authored* methodology notes.

        Important honesty boundary: the snapshot stored for each citation is an
        **authored summary written by this project**, not a byte-for-byte capture
        of the remote page. It is therefore recorded as ``UNREVIEWED`` and its
        provenance says so. A human reviewer must open the real source, confirm
        the citation, and promote the snapshot before the methodology is treated
        as trusted.

        The hash binding still matters: it proves the summary did not change
        after import, and it prevents a playbook from citing a source that has no
        local note at all.

        Idempotent: an existing playbook id is skipped, not overwritten. Sources
        are seeded first so a citation to an unregistered source fails loudly.
        """
        from research_core.sourced_playbooks import (
            citation_snapshot_content,
            playbook_content,
            sourced_playbooks,
        )

        self.seed_sources()  # every citation must reference a registered source
        created: list[str] = []
        skipped: list[str] = []
        with self.store._connect(immediate=True) as connection:
            context = self._validation_context(connection)
            existing_ids = {
                str(row["playbook_id"])
                for row in connection.execute(
                    "SELECT playbook_id FROM playbook_versions WHERE version = 1"
                ).fetchall()
            }
            existing_hashes = {
                str(row["content_hash"]): (str(row["playbook_id"]), row["version"])
                for row in connection.execute(
                    "SELECT playbook_id, version, content_hash "
                    "FROM playbook_versions"
                ).fetchall()
            }
            for entry in sourced_playbooks():
                if entry.playbook_id in existing_ids:
                    skipped.append(entry.playbook_id)
                    continue
                sources: list[dict[str, object]] = []
                for citation in entry.citations:
                    snapshot_text = citation_snapshot_content(citation)
                    snapshot_digest = hashlib.sha256(
                        snapshot_text.encode("utf-8")
                    ).hexdigest()
                    snapshot_id = str(uuid.uuid4())
                    now = _now()
                    connection.execute(
                        """
                        INSERT OR IGNORE INTO playbook_source_snapshots
                            (snapshot_id, source_id, version, section, content,
                             content_sha256, retrieved_at, review_state, provenance,
                             created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            snapshot_id,
                            citation.source_id,
                            "authored-summary-v1",
                            citation.reference,
                            snapshot_text,
                            snapshot_digest,
                            now,
                            "UNREVIEWED",
                            (
                                "AUTHORED SUMMARY of the cited public methodology, "
                                "not a captured page. Source to verify: "
                                f"{citation.url}"
                            ),
                            now,
                        ),
                    )
                    snapshot = connection.execute(
                        "SELECT * FROM playbook_source_snapshots "
                        "WHERE source_id = ? AND version = ? AND section = ? "
                        "AND content_sha256 = ?",
                        (
                            citation.source_id,
                            "authored-summary-v1",
                            citation.reference,
                            snapshot_digest,
                        ),
                    ).fetchone()
                    context["known_snapshots"].add(snapshot_digest)
                    sources.append(
                        {
                            "source_id": citation.source_id,
                            "reference": citation.reference,
                            "url": citation.url,
                            "content_sha256": snapshot["content_sha256"],
                            "snapshot_id": snapshot["snapshot_id"],
                            # This is a local authored note, not a fetched artifact.
                            "artifact_kind": "AUTHORED_SUMMARY",
                            "source_review_state": "UNREVIEWED",
                            "external_access": False,
                        }
                    )
                content = playbook_content(entry)
                content["sources"] = sources
                self._validate(content, context=context)
                digest = content_hash(content)
                if digest in existing_hashes:
                    duplicate_id, duplicate_version = existing_hashes[digest]
                    raise ValueError(
                        "Duplicate Playbook content already exists at "
                        f"{duplicate_id} v{duplicate_version}"
                    )
                now = _now()
                connection.execute(
                    "INSERT INTO playbooks (playbook_id, created_at, updated_at) "
                    "VALUES (?, ?, ?)",
                    (entry.playbook_id, now, now),
                )
                self._insert_version(
                    connection, entry.playbook_id, 1, "DRAFT", content, digest, now
                )
                existing_ids.add(entry.playbook_id)
                existing_hashes[digest] = (entry.playbook_id, 1)
                created.append(entry.playbook_id)
        return {"created": created, "skipped": skipped}


def _seed_source(snapshot_hash: str = "") -> list[dict[str, object]]:
    entry: dict[str, object] = {
        "source_id": "SRC-OWASP-WSTG",
        "reference": "SRC-OWASP-WSTG",
        "verification": "REFERENCE_RECORDED",
        "external_access": False,
    }
    if snapshot_hash:
        entry["content_sha256"] = snapshot_hash
    return [entry]


def _class_playbook(
    *,
    title: str,
    description: str,
    class_ids: list[str],
    surface_ids: list[str],
    root_cause_ids: list[str],
    impact_ids: list[str],
    technologies: list[str],
    feature_kinds: list[str],
    preconditions: list[str],
    objective: str,
    questions: list[str],
    hypothesis_patterns: list[str],
    indicators: list[str],
    methodology: list[str],
    expected: list[str],
    evidence: list[str],
    positive: dict[str, str],
    negative: dict[str, str],
    invalid: list[str],
    false_positive: list[str],
    capabilities: list[str],
    risk: str = "LOW",
) -> dict[str, object]:
    """Build a class-specific draft Playbook body.

    These are genuine investigative methods, distinct per class, not a single
    template with the class name substituted. They remain DRAFT: a human
    APPROVER must review and approve before any is treated as trusted
    methodology.
    """
    return {
        "title": title,
        "description": description,
        "vulnerability_class_ids": class_ids,
        "attack_surface_ids": surface_ids,
        "root_cause_ids": root_cause_ids,
        "impact_ids": impact_ids,
        "applicability": {
            "technologies": technologies,
            "feature_kinds": feature_kinds,
        },
        "preconditions": preconditions,
        "security_objective": objective,
        "research_questions": questions,
        "hypothesis_patterns": hypothesis_patterns,
        "indicators": indicators,
        "methodology": methodology,
        "expected_observations": expected,
        "evidence_requirements": evidence,
        "positive_conditions": positive,
        "negative_conditions": negative,
        "invalid_conditions": invalid,
        "false_positive_checks": false_positive,
        "required_capabilities": capabilities,
        "safety": {
            "risk": risk,
            "approval_required": risk != "LOW",
            "mock_only": True,
        },
        "stop_conditions": ["policy deny", "missing required context"],
        "dependencies": [],
        "conflicts": [],
        "sources": _seed_source(),
        "provenance": {
            "author": "phase14-seed",
            "status": "DRAFT_NOT_REVIEWED",
        },
    }


def class_seed_candidates() -> list[tuple[str, dict[str, object]]]:
    """Class-specific draft methodologies.

    Each entry encodes the class's real investigative question, so a class with
    a playbook is meaningfully different from a class that is merely registered.
    They are drafts and must be reviewed before use.
    """
    return [
        (
            "PB-AZ-04-TENANT-ISOLATION",
            _class_playbook(
                title="Tenant isolation boundary across two tenants",
                description=(
                    "Compare an object read under tenant A's identity against the "
                    "same object addressed from tenant B's context."
                ),
                class_ids=["AZ-04", "AZ-06"],
                surface_ids=["SURF-API-REST"],
                root_cause_ids=["RC-TENANT-SCOPE", "RC-AUTHZ-OBJECT"],
                impact_ids=["IMPACT-DATA-DISCLOSURE", "IMPACT-DATA-MODIFICATION"],
                technologies=["rest", "json"],
                feature_kinds=["tenant", "account", "object"],
                preconditions=[
                    "two authorized accounts in different tenants",
                    "an object owned by tenant A",
                ],
                objective=(
                    "Determine whether a request from tenant B can read or mutate "
                    "an object that belongs to tenant A."
                ),
                questions=[
                    "Is the owner derived from the authenticated session or from a request field?",
                    "Does the response change when only the tenant context changes?",
                ],
                hypothesis_patterns=[
                    "{method} {endpoint} must scope object access to the caller's tenant.",
                ],
                indicators=["tenant identifier", "object owner", "shared endpoint"],
                methodology=[
                    "Capture the owner-tenant baseline response and object identity.",
                    "Repeat the same request as the alternate tenant.",
                    "Compare object identity, owner field, and status across contexts.",
                    "Check whether the object is shared or cached between contexts.",
                ],
                expected=[
                    "Baseline returns the owner's object",
                    "Alternate is denied or returns a different owner's object",
                ],
                evidence=[
                    "baseline exchange",
                    "alternate-tenant exchange",
                    "object owner binding",
                ],
                positive={"alternate": "owner mismatch or cross-tenant data returned"},
                negative={"alternate": "denied or owner remains the baseline tenant"},
                invalid=["missing baseline", "same tenant for both contexts"],
                false_positive=[
                    "confirm the object is genuinely tenant-scoped",
                    "rule out a shared/public resource",
                ],
                capabilities=["read_only_execution", "two_account_contexts"],
            ),
        ),
        (
            "PB-AUTH-05-SESSION-LIFECYCLE",
            _class_playbook(
                title="Session invalidation and rotation",
                description=(
                    "Check whether a session is rotated on privilege change and "
                    "invalidated on logout, password change, and expiry."
                ),
                class_ids=["AUTH-05"],
                surface_ids=["SURF-AUTH-FLOW"],
                root_cause_ids=["RC-TOKEN-BINDING", "RC-STATE-VALIDATION"],
                impact_ids=["IMPACT-ACCOUNT-TAKEOVER", "IMPACT-BOUNDARY-BYPASS"],
                technologies=["session", "cookie"],
                feature_kinds=["auth", "session"],
                preconditions=[
                    "an authorized account with a current session",
                    "a supported logout and password-change flow",
                ],
                objective=(
                    "Determine whether old session state remains usable after it "
                    "should have been invalidated."
                ),
                questions=[
                    "Does the session identifier change after login or privilege change?",
                    "Is the previous session rejected after logout or password change?",
                ],
                hypothesis_patterns=[
                    "Session state must be invalidated after {event}.",
                ],
                indicators=["session cookie", "logout endpoint", "password change"],
                methodology=[
                    "Capture the baseline session identifier.",
                    "Perform the state change (logout or password change).",
                    "Replay the pre-change session identifier.",
                    "Compare whether the old session still grants access.",
                ],
                expected=[
                    "Old session rejected after invalidation",
                    "New session issued on rotation",
                ],
                evidence=[
                    "pre-change session state",
                    "post-change replay result",
                    "session identifier comparison",
                ],
                positive={"replayed_session": "old session still authorized"},
                negative={"replayed_session": "old session rejected"},
                invalid=["no supported logout flow", "no baseline session"],
                false_positive=[
                    "rule out a parallel valid session",
                    "distinguish rotation from multi-device sessions",
                ],
                capabilities=["read_only_execution", "session_lifecycle_fixture"],
            ),
        ),
        (
            "PB-INJ-01-REFLECTED-CONTEXT",
            _class_playbook(
                title="Reflected output encoding by context",
                description=(
                    "Determine whether user input is reflected into an executable "
                    "HTML/JS context without context-appropriate encoding."
                ),
                class_ids=["INJ-01", "INJ-09"],
                surface_ids=["SURF-WEB-UI"],
                root_cause_ids=["RC-INPUT-HANDLING"],
                impact_ids=["IMPACT-CODE-EXECUTION", "IMPACT-DATA-DISCLOSURE"],
                technologies=["html", "javascript"],
                feature_kinds=["search", "profile", "error"],
                preconditions=[
                    "a parameter reflected into the response",
                    "an identifiable output context",
                ],
                objective=(
                    "Determine whether reflected input reaches an executable "
                    "context without adequate encoding."
                ),
                questions=[
                    "Which response context does the parameter land in?",
                    "Is the encoding appropriate to that context?",
                ],
                hypothesis_patterns=[
                    "{endpoint} must encode {param} for its output context.",
                ],
                indicators=["reflected parameter", "HTML/JS context", "error page"],
                methodology=[
                    "Send a unique alphanumeric marker and locate it in the response.",
                    "Identify the surrounding context (HTML body, attribute, script).",
                    "Check whether context-appropriate encoding is applied.",
                    "Confirm behaviour in a browser context where permitted.",
                ],
                expected=[
                    "Marker is encoded or rejected",
                    "Marker appears verbatim in an executable context if vulnerable",
                ],
                evidence=[
                    "baseline response",
                    "marker response",
                    "surrounding context excerpt",
                ],
                positive={"context": "marker unencoded in executable context"},
                negative={"context": "marker encoded or neutralized"},
                invalid=["non-unique marker", "marker absent from baseline"],
                false_positive=[
                    "verify the marker is not naturally present",
                    "confirm actual execution, not string presence",
                ],
                capabilities=["read_only_execution", "browser_context"],
            ),
        ),
        (
            "PB-BRW-02-CORS-CREDENTIALED-READ",
            _class_playbook(
                title="Credentialed cross-origin read via CORS",
                description=(
                    "Determine whether an untrusted origin can make a credentialed "
                    "cross-origin read of authenticated data."
                ),
                class_ids=["BRW-02"],
                surface_ids=["SURF-API-REST", "SURF-BROWSER-PROTOCOL"],
                root_cause_ids=["RC-TRUST-BOUNDARY"],
                impact_ids=["IMPACT-DATA-DISCLOSURE"],
                technologies=["browser", "http"],
                feature_kinds=["api", "data"],
                preconditions=[
                    "an authenticated endpoint returning sensitive data",
                    "a controllable Origin header",
                ],
                objective=(
                    "Determine whether an arbitrary origin is trusted for "
                    "credentialed reads."
                ),
                questions=[
                    "Is Origin reflected in Access-Control-Allow-Origin?",
                    "Is Access-Control-Allow-Credentials true?",
                ],
                hypothesis_patterns=[
                    "{endpoint} must not allow credentialed reads from arbitrary origins.",
                ],
                indicators=["CORS headers", "credentials mode", "sensitive response"],
                methodology=[
                    "Send the baseline request and record CORS headers.",
                    "Send a request with a foreign Origin and observe reflection.",
                    "Check whether credentials are allowed.",
                    "Confirm an actual cross-origin read in a browser where permitted.",
                ],
                expected=[
                    "Foreign origin rejected or not credentialed",
                    "Reflected origin with credentials indicates exposure",
                ],
                evidence=[
                    "baseline CORS headers",
                    "foreign-origin response headers",
                    "browser read result where applicable",
                ],
                positive={"cors": "foreign origin allowed with credentials"},
                negative={"cors": "fixed allowlist or no credentials"},
                invalid=["no sensitive endpoint", "no Origin control"],
                false_positive=[
                    "headers alone are not proof without a credentialed read",
                    "check whether the endpoint requires authentication",
                ],
                capabilities=["read_only_execution", "browser_context"],
            ),
        ),
    ]
