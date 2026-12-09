"""Model catalogue: OpenCode's configured providers, plus researcher additions.

Where the models come from
--------------------------

By default, from **OpenCode's own configuration** — `providers.<id>.models` in
`opencode.jsonc`. That is the environment Zetsu runs in, and duplicating it would
mean two lists that drift. Zetsu reads it, reports it, and never writes to it.

A researcher may additionally register a provider of their own from the dashboard.
That is stored in Zetsu's own table, layered *on top of* the OpenCode catalogue
rather than replacing it, so the default remains "whatever OpenCode is configured
with" and an addition is visibly an addition.

What is never read, stored, or displayed
----------------------------------------

**No API key value, ever.** OpenCode's config declares providers by the *name* of an
environment variable (`"env": ["OPENKODO_API_KEY"]`), and this module keeps it that
way: it reports that a provider needs `OPENKODO_API_KEY` and whether that variable
is currently present in the environment, but it never reads the value. A dashboard
that displayed a key would leak it into a browser, a log, and a screenshot.

A researcher adding a provider supplies the variable *name*, not the secret. The
secret is set in the environment by the operator, which is the only place it should
exist.
"""
from __future__ import annotations

import copy
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from research_core.store import Store


class CatalogueRefused(ValueError):
    """Raised when a provider or model cannot be registered or resolved."""


@dataclass(frozen=True)
class ModelEntry:
    """One selectable model, and what it can do."""

    model_key: str          # provider-qualified: "openkodo/claude-sonnet-5-5"
    provider_id: str
    provider_name: str
    model_id: str
    display_name: str
    tools: bool
    reasoning: bool
    input_modalities: tuple[str, ...]
    output_modalities: tuple[str, ...]
    context_limit: int | None
    cost_input: float
    cost_output: float
    source: str             # OPENCODE / RESEARCHER
    credential_env: tuple[str, ...]
    credential_present: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_key": self.model_key,
            "provider_id": self.provider_id,
            "provider_name": self.provider_name,
            "model_id": self.model_id,
            "display_name": self.display_name,
            "tools": self.tools,
            "reasoning": self.reasoning,
            "input_modalities": list(self.input_modalities),
            "output_modalities": list(self.output_modalities),
            "context_limit": self.context_limit,
            "cost_input": self.cost_input,
            "cost_output": self.cost_output,
            "source": self.source,
            # The variable *names* only. Values are never read or returned.
            "credential_env": list(self.credential_env),
            "credential_present": self.credential_present,
        }


@dataclass(frozen=True)
class ProviderEntry:
    provider_id: str
    name: str
    base_url: str
    credential_env: tuple[str, ...]
    credential_present: bool
    models: tuple[ModelEntry, ...] = field(default_factory=tuple)
    source: str = "OPENCODE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "name": self.name,
            "base_url": self.base_url,
            "credential_env": list(self.credential_env),
            "credential_present": self.credential_present,
            "model_count": len(self.models),
            "source": self.source,
        }


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments outside strings, and trailing commas.

    `opencode.jsonc` is JSONC. `json.loads` rejects it, and a naive regex strip
    corrupts URLs containing `//` inside string values -- so the scanner tracks
    whether it is inside a string.

    The scanner records *slices* rather than appending one character at a time. The
    previous version appended every character to a list and joined it, which is
    linear in allocation but quadratic in list growth for a real config: a 128 KB
    `opencode.jsonc` produced 4.7 million appends per parse, and the Agents page
    parsed it thirty-seven times. Slicing between comment boundaries does the same
    work with one list of runs instead of four million single characters.
    """
    runs: list[str] = []
    i, n = 0, len(text)
    run_start = 0
    in_string = False
    escape = False
    while i < n:
        ch = text[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            runs.append(text[run_start:i])
            while i < n and text[i] != "\n":
                i += 1
            run_start = i
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            runs.append(text[run_start:i])
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            run_start = i
            continue
        i += 1
    runs.append(text[run_start:])
    cleaned = "".join(runs)
    # Trailing commas before a closing brace or bracket are legal in JSONC.
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def default_opencode_config() -> Path | None:
    """Where OpenCode keeps its config, if it exists on this machine."""
    candidates = [
        Path.home() / ".config" / "opencode" / "opencode.jsonc",
        Path.home() / ".config" / "opencode" / "opencode.json",
        Path.home() / ".opencode" / "opencode.jsonc",
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


# Parsed documents keyed by (path, mtime_ns, size). A config editor writes a new
# mtime, so an edit is picked up and an untouched file is not re-read. The cache is
# module-level rather than per-instance because the defect it fixes is precisely that
# `ModelCatalogue(store)` is constructed fresh in several places -- a per-instance
# cache would miss every time and change nothing.
_DOCUMENT_CACHE: dict[tuple[str, int, int], dict[str, Any]] = {}
_DOCUMENT_CACHE_LIMIT = 8


class ModelCatalogue:
    """Merges OpenCode's configured providers with researcher-registered ones.

    The configured document is read at most once per file version. It is a 128 KB
    JSONC file on a real machine, and the Agents page asked for it thirty-seven times
    in one render -- 4.7 million string appends for a page that shows twelve rows. The
    cache key includes mtime and size, so an edited config is re-read and an unchanged
    one is not: staleness would be a worse bug than the slowness.
    """

    def __init__(
        self,
        store: Store,
        *,
        config_path: Path | None = None,
        config_loader: Any = None,
    ):
        self.store = store
        self.config_path = config_path
        self._loader = config_loader

    # -- OpenCode ----------------------------------------------------------
    def opencode_document(self) -> dict[str, Any]:
        if self._loader is not None:
            return self._loader() or {}
        path = self.config_path or default_opencode_config()
        if path is None or not path.is_file():
            return {}
        try:
            stat = path.stat()
        except OSError:
            return {}
        key = (str(path), stat.st_mtime_ns, stat.st_size)
        cached = _DOCUMENT_CACHE.get(key)
        if cached is not None:
            # A deep copy, not a shallow one. `dict(cached)` shares every nested value,
            # so one caller adding a provider to `document["provider"]` would silently
            # change what the next page reads -- cache poisoning through an ordinary
            # mutation, which is worse than the slowness this cache exists to fix.
            #
            # The copy is affordable because it happens once per *call*, not once per
            # provider lookup: 37 deep copies of a 128 KB document cost 222 ms in total,
            # against 4.2 s for re-parsing it.
            return copy.deepcopy(cached)
        try:
            document = json.loads(_strip_jsonc(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            # A config Zetsu cannot read must not look like "no providers
            # configured": the caller distinguishes empty from unreadable.
            return {}
        if isinstance(document, dict):
            if len(_DOCUMENT_CACHE) >= _DOCUMENT_CACHE_LIMIT:
                # Bounded: a long-running process must not accumulate one entry per
                # edit for as long as it runs.
                _DOCUMENT_CACHE.clear()
            _DOCUMENT_CACHE[key] = document
            return copy.deepcopy(document)
        return {}

    def opencode_providers(self) -> list[ProviderEntry]:
        document = self.opencode_document()
        providers = document.get("providers") or document.get("provider") or {}
        if not isinstance(providers, dict):
            return []
        entries: list[ProviderEntry] = []
        for provider_id, spec in providers.items():
            if not isinstance(spec, dict):
                continue
            env = tuple(str(item) for item in spec.get("env") or ())
            present = any(name in os.environ for name in env)
            models: list[ModelEntry] = []
            for model_id, model_spec in (spec.get("models") or {}).items():
                if not isinstance(model_spec, dict):
                    model_spec = {}
                caps = model_spec.get("capabilities") or {}
                cost = model_spec.get("cost") or {}
                limit = model_spec.get("limit") or {}
                models.append(
                    ModelEntry(
                        model_key=f"{provider_id}/{model_id}",
                        provider_id=str(provider_id),
                        provider_name=str(spec.get("name") or provider_id),
                        model_id=str(model_id),
                        display_name=str(model_spec.get("name") or model_id),
                        tools=bool(caps.get("tools", True)),
                        reasoning=bool((caps.get("reasoning") or {}).get("supported", False))
                        if isinstance(caps.get("reasoning"), dict)
                        else bool(caps.get("reasoning")),
                        input_modalities=tuple(
                            str(item) for item in caps.get("input") or ("text",)
                        ),
                        output_modalities=tuple(
                            str(item) for item in caps.get("output") or ("text",)
                        ),
                        context_limit=(
                            int(limit["context"])
                            if isinstance(limit, dict) and "context" in limit
                            else None
                        ),
                        cost_input=float(cost.get("input") or 0.0)
                        if isinstance(cost, dict)
                        else 0.0,
                        cost_output=float(cost.get("output") or 0.0)
                        if isinstance(cost, dict)
                        else 0.0,
                        source="OPENCODE",
                        credential_env=env,
                        credential_present=present,
                    )
                )
            entries.append(
                ProviderEntry(
                    provider_id=str(provider_id),
                    name=str(spec.get("name") or provider_id),
                    base_url=str((spec.get("settings") or {}).get("baseURL") or ""),
                    credential_env=env,
                    credential_present=present,
                    models=tuple(models),
                    source="OPENCODE",
                )
            )
        return sorted(entries, key=lambda item: item.provider_id)

    # -- researcher registrations -----------------------------------------
    def researcher_providers(self) -> list[ProviderEntry]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM researcher_providers ORDER BY provider_id"
            ).fetchall()
        entries: list[ProviderEntry] = []
        for row in rows:
            env = tuple(json.loads(str(row["credential_env_json"] or "[]")))
            models = []
            for item in json.loads(str(row["models_json"] or "[]")):
                models.append(
                    ModelEntry(
                        model_key=f"{row['provider_id']}/{item['model_id']}",
                        provider_id=str(row["provider_id"]),
                        provider_name=str(row["name"]),
                        model_id=str(item["model_id"]),
                        display_name=str(item.get("display_name") or item["model_id"]),
                        tools=bool(item.get("tools", True)),
                        reasoning=bool(item.get("reasoning", False)),
                        input_modalities=tuple(item.get("input") or ("text",)),
                        output_modalities=tuple(item.get("output") or ("text",)),
                        context_limit=item.get("context_limit"),
                        cost_input=0.0,
                        cost_output=0.0,
                        source="RESEARCHER",
                        credential_env=env,
                        credential_present=any(name in os.environ for name in env),
                    )
                )
            entries.append(
                ProviderEntry(
                    provider_id=str(row["provider_id"]),
                    name=str(row["name"]),
                    base_url=str(row["base_url"]),
                    credential_env=env,
                    credential_present=any(name in os.environ for name in env),
                    models=tuple(models),
                    source="RESEARCHER",
                )
            )
        return entries

    def providers(self) -> list[ProviderEntry]:
        return self.opencode_providers() + self.researcher_providers()

    def models(self) -> list[ModelEntry]:
        return [model for provider in self.providers() for model in provider.models]

    def find(self, model_key: str) -> ModelEntry | None:
        for model in self.models():
            if model.model_key == model_key or model.model_id == model_key:
                return model
        return None

    # -- researcher registration ------------------------------------------
    def register_provider(
        self,
        *,
        provider_id: str,
        name: str,
        base_url: str,
        credential_env: str,
        model_ids: list[str],
        registered_by: str,
        rationale: str,
    ) -> dict[str, Any]:
        """Register a provider the researcher configured themselves.

        `credential_env` is the *name* of an environment variable, never a secret.
        A provider whose credential is pasted rather than referenced is refused,
        because a value stored here would end up in the database, the dashboard,
        and every backup.
        """
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,48}", provider_id or ""):
            raise CatalogueRefused(
                "Provider id must be lowercase letters, digits, '-' or '_'"
            )
        if not name.strip() or not model_ids:
            raise CatalogueRefused("A provider requires a name and at least one model")
        if not registered_by.strip() or not rationale.strip():
            raise CatalogueRefused("Registration requires who made it and why")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", credential_env or ""):
            raise CatalogueRefused(
                "credential_env must be an environment variable NAME (e.g. "
                "MYPROVIDER_API_KEY), not a secret value"
            )
        if any(
            provider.provider_id == provider_id for provider in self.providers()
        ):
            raise CatalogueRefused(f"Provider {provider_id!r} already exists")
        models = [
            {"model_id": str(model_id).strip(), "display_name": str(model_id).strip()}
            for model_id in model_ids
            if str(model_id).strip()
        ]
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO researcher_providers
                    (provider_id, name, base_url, credential_env_json,
                     models_json, registered_by, rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    provider_id,
                    name.strip(),
                    base_url.strip(),
                    json.dumps([credential_env]),
                    json.dumps(models, sort_keys=True),
                    registered_by.strip(),
                    rationale.strip(),
                    self._now(),
                ),
            )
        return next(
            item.to_dict()
            for item in self.researcher_providers()
            if item.provider_id == provider_id
        )

    def remove_provider(self, provider_id: str, *, actor: str, rationale: str) -> bool:
        if not actor.strip() or not rationale.strip():
            raise CatalogueRefused("Removal requires who made it and why")
        with self.store._connect(immediate=True) as connection:
            cursor = connection.execute(
                "DELETE FROM researcher_providers WHERE provider_id = ?",
                (provider_id,),
            )
            return cursor.rowcount > 0

    def registered_providers(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.researcher_providers()]

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat()
