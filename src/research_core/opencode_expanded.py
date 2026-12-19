"""Extended backend operations for the native OpenCode Primary Agent.

Additive integration for capabilities that were previously only reachable
through individual terminal commands or absent from native tool schemas:
program-page discovery/onboarding, governed public-web research (DDR-03),
contextual methodology / blind-spot research, research knowledge recording and
specialist coordination.  Every handler composes the existing Zetsu services;
none implements a parallel execution/authority path.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from research_core.program_discovery import (
    ProgramDiscovery,
    html_to_text,
    static_fetcher,
)
from research_core.store import Store


class ExpandedWorkflowError(ValueError):
    """Safe refusal from an extended OpenCode workflow operation."""


def _require(payload: dict[str, Any], key: str) -> str:
    value = str(payload.get(key) or "").strip()
    if not value:
        raise ExpandedWorkflowError(f"{key} is required")
    return value


def _require_engagement(store: Store, engagement_id: str) -> Any:
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        raise ExpandedWorkflowError("Engagement does not exist")
    return engagement


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _opencode_mcp_servers(store: Store) -> list[dict[str, Any]]:
    """Read the host's declared MCP servers from OpenCode config (no connections)."""
    from research_core.model_catalogue import ModelCatalogue

    document = ModelCatalogue(store).opencode_document()
    mcp = document.get("mcp") if isinstance(document, dict) else {}
    declared: object = {}
    if isinstance(mcp, dict):
        declared = mcp.get("servers") if isinstance(mcp.get("servers"), dict) else mcp
    servers: list[dict[str, Any]] = []
    if isinstance(declared, dict):
        for name, spec in declared.items():
            if not isinstance(spec, dict):
                continue
            command = spec.get("command")
            if isinstance(command, str):
                command = [command]
            if not isinstance(command, list) or not command:
                continue
            servers.append(
                {
                    "name": str(name),
                    "command": [str(item) for item in command],
                    "tools": [str(item) for item in (spec.get("tools") or []) if str(item).strip()],
                    "type": str(spec.get("type") or ""),
                }
            )
    return servers


def _browser_candidate(store: Store, preferred_server: str = "") -> dict[str, Any] | None:
    from research_core.environment_discovery import discover_browser_server

    servers = _opencode_mcp_servers(store)
    if preferred_server:
        for server in servers:
            if str(server.get("name")) == preferred_server and server.get("command"):
                proposal = discover_browser_server(
                    [
                        {
                            "name": str(server.get("name")),
                            "tools": list(server.get("tools") or ["browser_navigate"]),
                            "command": list(server.get("command") or []),
                        }
                    ]
                )
                if proposal is not None:
                    return proposal
    return discover_browser_server(servers)


def program_page_text(
    store: Store,
    url: str,
    *,
    use_browser: bool = True,
    preferred_server: str = "",
) -> dict[str, Any]:
    """Retrieve a public program page as text, preferring a rendered browser."""
    target = str(url or "").strip()
    if not target.startswith(("http://", "https://")):
        raise ExpandedWorkflowError("program URL must be an absolute http(s) URL")
    browser_error = ""
    if use_browser:
        try:
            from research_core.adapters import AdapterCallContext, McpBrowserAdapter
            from research_core.mcp_client import McpStdioClient

            proposal = _browser_candidate(store, preferred_server)
            if proposal is None or not proposal.get("command"):
                raise RuntimeError("no host-declared browser MCP server is available")
            command = [str(item) for item in proposal["command"]]
            adapter = McpBrowserAdapter(
                adapter_id="zetsu-program-discovery-browser",
                client_factory=lambda: McpStdioClient(command, timeout=120),
                server_name=str(proposal.get("server") or "browser"),
            )
            result = adapter.execute(
                AdapterCallContext(
                    engagement_id="program-discovery",
                    purpose=f"read public program page: {target}",
                    authorization_reference="researcher-supplied program URL",
                ),
                operation="page_text",
                payload={"url": target},
            )
            text = str((result.data or {}).get("text") or "")
            if text.strip():
                return {
                    "text": text,
                    "fetched_with": "rendered-browser",
                    "browser_server": str(proposal.get("server") or ""),
                    "browser_error": "",
                }
            browser_error = "rendered browser returned no page text"
        except Exception as exc:  # noqa: BLE001 - explicit static fallback with note
            browser_error = f"{type(exc).__name__}: {str(exc)[:200]}"
    try:
        text = html_to_text(static_fetcher(target))
    except Exception as exc:  # noqa: BLE001
        raise ExpandedWorkflowError(
            f"program page could not be read: {type(exc).__name__}"
        ) from exc
    return {
        "text": text,
        "fetched_with": "static-http",
        "browser_server": "",
        "browser_error": browser_error,
    }



def browser_capture(
    store: Store,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Capture one page through the host-declared browser MCP server."""
    from research_core.adapters import AdapterCallContext, McpBrowserAdapter
    from research_core.mcp_client import McpStdioClient

    preferred = str(payload.get("server") or "").strip()
    url = str(payload.get("url") or "").strip()
    if not url.startswith(("http://", "https://")):
        raise ExpandedWorkflowError("browser capture requires an absolute http(s) URL")
    proposal = _browser_candidate(store, preferred)
    if proposal is None or not proposal.get("command"):
        raise ExpandedWorkflowError(
            "no host-declared browser MCP server with a launch command is available"
        )
    command = [str(item) for item in proposal["command"]]
    adapter = McpBrowserAdapter(
        adapter_id="opencode-browser-capture",
        client_factory=lambda: McpStdioClient(command, timeout=90),
        server_name=str(proposal.get("server") or "browser"),
    )
    result = adapter.execute(
        AdapterCallContext(
            engagement_id="opencode-browser-capture",
            purpose=str(payload.get("purpose") or "researcher-requested browser capture"),
            authorization_reference="opencode-primary-agent bound engagement",
        ),
        operation="navigate",
        payload={"url": url},
    )
    return {
        "status": "CAPTURED",
        "server": str(proposal.get("server") or ""),
        "url": result.data.get("url") or url,
        "tool": result.data.get("tool"),
        "navigation": result.data.get("navigation") or "",
        "snapshot": result.data.get("snapshot") or "",
        "console": result.data.get("console") or "",
        "external_effect": result.external_effect,
        "registered": False,
        "capture_boundary": (
            "Plugin record only; target-page browser research Evidence is collected "
            "through recon_manage live_recon/live_hunt --browser under the Engagement."
        ),
    }

def _discovered_program(
    store: Store,
    payload: dict[str, Any],
) -> tuple[Any, dict[str, Any]]:
    url = _require(payload, "url")
    use_browser = payload.get("use_browser", True) is not False
    preferred = str(payload.get("server") or "").strip()
    fetched = program_page_text(
        store,
        url,
        use_browser=use_browser,
        preferred_server=preferred,
    )
    text = str(fetched["text"])
    fetch_kind = str(fetched["fetched_with"])

    def fetcher(_target: str) -> str:
        return text

    setattr(fetcher, "kind", fetch_kind)
    program = ProgramDiscovery(fetcher).discover(url)
    override_name = str(payload.get("name") or "").strip()
    if override_name:
        program.program_name = override_name
    detail = {
        "program": program.to_dict(),
        "fetched_with": fetch_kind,
        "browser_server": fetched.get("browser_server") or "",
        "browser_error": fetched.get("browser_error") or "",
        "page_characters": len(text),
        "page_text": text[:6000],
        "page_text_truncated": len(text) > 6000,
        "render_warning": (
            "Rendered browser was unavailable; the static HTTP result may be a "
            "JavaScript shell and cannot be treated as the complete program page."
            if fetch_kind != "rendered-browser"
            else ""
        ),
    }
    return program, detail


def program_extract(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    _, detail = _discovered_program(store, payload)
    return {
        "status": "EXTRACTED",
        "created": False,
        **detail,
        "note": (
            "Parsed from the rendered public program page; nothing was created or "
            "activated. Unclassified hostnames are reported but never placed in scope."
        ),
    }


def program_discover(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.domain import ScopeRule
    from research_core.program_policy import ProgramPolicyIngestor

    url = _require(payload, "url")
    program, detail = _discovered_program(store, payload)
    if not program.in_scope:
        return {
            "status": "NO_SCOPE_READ",
            "created": False,
            "engagement_id": None,
            "policy_id": None,
            **detail,
            "note": (
                "No in-scope targets were read from the page; onboarding refused to "
                "invent a target and created nothing."
            ),
        }
    rules = []
    skipped: list[str] = []
    for entry in program.in_scope:
        text = str(entry).strip().lower().rstrip("/")
        if not text:
            continue
        if text.startswith("*."):
            try:
                rules.append(ScopeRule.wildcard(text, source_reference=url))
            except ValueError as exc:
                skipped.append(f"{text} ({exc})")
            continue
        host_part, _, path_part = text.partition("/")
        host_part = host_part.split(":", 1)[0]
        if not host_part:
            continue
        try:
            if path_part:
                rules.append(
                    ScopeRule.from_origin(
                        f"https://{host_part}",
                        path_prefix=f"/{path_part}",
                        source_reference=url,
                    )
                )
            else:
                rules.append(
                    ScopeRule.from_origin(
                        f"https://{host_part}", source_reference=url
                    )
                )
        except ValueError as exc:
            skipped.append(f"{text} ({exc})")
    if not rules:
        return {
            "status": "NO_SCOPE_RULE",
            "created": False,
            "engagement_id": None,
            "policy_id": None,
            **detail,
            "skipped_scope_entries": skipped,
            "note": "Scope entries were read but none could be expressed as a scope rule.",
        }
    program_name = program.program_name or "Discovered program"
    engagement = store.create_engagement(program_name, rules)
    engagement_id = engagement.engagement_id
    ingestor = ProgramPolicyIngestor(store)
    policy = ingestor.ingest(
        engagement_id=engagement_id,
        program_name=program_name,
        source_reference=url,
        text=program.policy_text(),
    )
    return {
        "status": "DRAFT_CREATED",
        "created": True,
        "engagement_id": engagement_id,
        "policy_id": policy["policy_id"],
        "policy_state": policy["state"],
        "engagement_state": "DRAFT",
        "skipped_scope_entries": skipped,
        **detail,
        "activation_required": True,
        "policy_review_required": True,
        "activated": False,
        "note": (
            "Draft Engagement and DRAFT program policy were created from the page. "
            "The researcher must review the policy/scope and explicitly approve "
            "review and exact activation; discovery never authorizes testing."
        ),
    }


def _engagement_deny_terms(store: Store, engagement_id: str) -> tuple[str, ...]:
    engagement = _require_engagement(store, engagement_id)
    values = [str(engagement.name)]
    values.extend(str(rule.host) for rule in store.get_active_scope_rules(engagement_id))
    values.extend(str(feature["name"]) for feature in store.list_features(engagement_id)[:10])
    return tuple(
        item.strip()
        for item in values
        if isinstance(item, str) and len(item.strip()) >= 4
    )


def public_research(
    store: Store,
    payload: dict[str, Any],
    *,
    session_id: str = "",
) -> dict[str, Any]:
    from research_core.external_research import PublicWebResearchProvider

    engagement_id = str(payload.get("engagement_id") or "").strip()
    query = str(payload.get("query") or "").strip()
    urls = [str(item).strip() for item in _list(payload.get("source_urls")) if str(item).strip()]
    if not query and not urls:
        raise ExpandedWorkflowError("query or source_urls is required")
    deny_terms = _engagement_deny_terms(store, engagement_id) if engagement_id else ()
    provider = PublicWebResearchProvider(
        store,
        max_sources=int(payload.get("max_sources") or 5),
    )
    result = provider.search(
        query or "public security research source",
        source_urls=urls,
        approved_by=f"opencode-{session_id[:48] or 'researcher'}",
        purpose=str(payload.get("purpose") or "Primary Agent public web research"),
        deny_terms=deny_terms,
    )
    result["engagement_id"] = engagement_id or None
    result["scope_isolation"] = (
        "Engagement identifiers, hosts and feature names are deny-terms for the "
        "outbound query; only the sanitised generic query leaves the process."
        if engagement_id
        else "No engagement was bound; standard DDR-03 sanitisation was applied."
    )
    return result


def methodology_research(
    store: Store,
    data_dir: Path,
    payload: dict[str, Any],
) -> dict[str, Any]:
    from research_core.factory import build_mock_system
    from research_core.methodology_research import MethodologyResearchService
    from research_core.external_research import PublicWebResearchProvider

    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    system = build_mock_system(store, data_dir)
    use_external = payload.get("external", True) is not False
    if use_external:
        provider = PublicWebResearchProvider(store)
        service = MethodologyResearchService(
            store, system["evidence"], provider=provider
        )
    else:
        service = system["methodology_agent"].service
    result = service.research(
        engagement_id,
        investigation_id=str(payload.get("investigation_id") or "").strip() or None,
        hypothesis_id=str(payload.get("hypothesis_id") or "").strip() or None,
        vulnerability_class=str(payload.get("vulnerability_class") or "").strip() or None,
        research_question=str(payload.get("research_question") or "").strip() or None,
    )
    result["external_research_mode"] = "PUBLIC_WEB_DDR03" if use_external else "LOCAL_SYNTHETIC"
    return result


def methodology_hypotheses(
    store: Store,
    data_dir: Path,
    payload: dict[str, Any],
) -> dict[str, Any]:
    from research_core.factory import build_mock_system
    from research_core.research_agents import MethodologyResearchAgent
    from research_core.external_research import PublicWebResearchProvider

    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    investigation_id = _require(payload, "investigation_id")
    system = build_mock_system(store, data_dir)
    agent = MethodologyResearchAgent(
        store,
        system["evidence"],
        system["model_gateway"],
        system["learning"],
        provider=PublicWebResearchProvider(store),
    )
    findings = _list(payload.get("finding_ids"))
    return {
        "engagement_id": engagement_id,
        "investigation_id": investigation_id,
        "hypotheses": agent.propose_hypotheses(
            engagement_id,
            investigation_id=investigation_id,
            finding_ids=[str(item) for item in findings if str(item).strip()] or None,
        ),
        "advisory_only": True,
        "execution_authorized": False,
    }


def methodology_refine(
    store: Store,
    data_dir: Path,
    payload: dict[str, Any],
) -> dict[str, Any]:
    from research_core.factory import build_mock_system
    from research_core.research_agents import MethodologyResearchAgent
    from research_core.external_research import PublicWebResearchProvider

    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    hypothesis_id = _require(payload, "hypothesis_id")
    system = build_mock_system(store, data_dir)
    agent = MethodologyResearchAgent(
        store,
        system["evidence"],
        system["model_gateway"],
        system["learning"],
        provider=PublicWebResearchProvider(store),
    )
    return agent.suggest_test_plan_refinement(
        engagement_id, hypothesis_id=hypothesis_id
    )


def blindspot_review(
    store: Store,
    payload: dict[str, Any],
) -> dict[str, Any]:
    from research_core.external_research import PublicWebResearchProvider
    from research_core.research_synthesis import BlindSpotResearchService

    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    use_external = payload.get("external", True) is not False
    service = BlindSpotResearchService(
        store,
        public_provider=PublicWebResearchProvider(store) if use_external else None,
    )
    result = service.review(engagement_id)
    result["external_research_mode"] = (
        "PUBLIC_WEB_DDR03" if use_external else "LOCAL_SYNTHETIC"
    )
    return result


def blindspot_hypotheses(
    store: Store,
    payload: dict[str, Any],
) -> dict[str, Any]:
    from research_core.research_synthesis import BlindSpotResearchService

    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    return {
        "engagement_id": engagement_id,
        "hypotheses": BlindSpotResearchService(store).propose_hypotheses(
            engagement_id
        ),
        "advisory_only": True,
        "execution_authorized": False,
    }


def research_record_knowledge(
    store: Store,
    payload: dict[str, Any],
) -> dict[str, Any]:
    from research_core.research_governance import KnowledgeStage, ResearchGovernance

    engagement_id = str(payload.get("engagement_id") or "").strip() or None
    if engagement_id:
        _require_engagement(store, engagement_id)
    title = _require(payload, "title")
    governance = ResearchGovernance(store)
    stage = str(payload.get("stage") or KnowledgeStage.INSIGHT.value).upper()
    if stage == KnowledgeStage.APPROVED.value:
        raise ExpandedWorkflowError(
            "New research knowledge must start below APPROVED; promote separately "
            "with an explicit APPROVER decision."
        )
    record = governance.record_knowledge(
        engagement_id=engagement_id,
        title=title,
        problem=_require(payload, "problem"),
        root_cause=_require(payload, "root_cause"),
        mechanism=_require(payload, "mechanism"),
        preconditions=[str(item) for item in _list(payload.get("preconditions")) if str(item).strip()],
        evidence_expectations=[
            str(item) for item in _list(payload.get("evidence_expectations")) if str(item).strip()
        ],
        limitations=[str(item) for item in _list(payload.get("limitations")) if str(item).strip()],
        source_id=str(payload.get("source_id") or "").strip() or None,
        stage=stage,
        uncertainty=str(payload.get("uncertainty") or ""),
        technique_id=str(payload.get("technique_id") or ""),
    )
    return {
        "status": "RECORDED",
        "knowledge": record,
        "usable_as_evidence": False,
        "auto_promoted": False,
        "advisory_only": True,
    }


def _specialist_service(store: Store, data_dir: Path) -> Any:
    from research_core.factory import build_mock_system
    from research_core.specialists import SpecialistOrchestrationService

    system = build_mock_system(store, data_dir)
    return SpecialistOrchestrationService(store, system["evidence"])



def researcher_manage(
    store: Store,
    data_dir: Path,
    payload: dict[str, Any],
    *,
    session_id: str = "",
) -> dict[str, Any]:
    """Researcher-authenticated interventions/sessions/tool calls.

    The OpenCode session is the researcher's authenticated host context. The
    tool issues a short-lived in-process local identity token with principal
    ``opencode-<session>`` and the required role, passes it to the existing
    service, and never returns or stores the token.  Researcher decisions still
    require the researcher's explicit conversational instruction; the agent may
    not invent intervention decisions or execute them autonomously.
    """
    from research_core.factory import build_mock_system
    from research_core.identity import LocalIdentityAuthority

    action = str(payload.get("action") or "").strip().lower()
    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    system = build_mock_system(store, data_dir)
    authority: LocalIdentityAuthority = system["identity_authority"]
    principal = f"opencode-{str(session_id or 'researcher')[:48]}"

    if action.startswith("session_"):
        sessions = system["researcher_sessions"]
        token = authority.issue(
            principal_id=principal,
            role="RESEARCHER",
            engagement_id=engagement_id,
            ttl_seconds=300,
        )
        session_action = action.split("_", 1)[1]
        if session_action == "start":
            return sessions.start(engagement_id, token=token)
        researcher_session_id = _require(payload, "researcher_session_id")
        if session_action == "execute":
            return sessions.execute(
                researcher_session_id,
                token=token,
                command=_require(payload, "command"),
                dedup_key=str(payload.get("dedup_key") or "").strip() or None,
            )
        if session_action == "resume":
            return sessions.resume(researcher_session_id, token=token)
        if session_action == "close":
            return sessions.close(researcher_session_id, token=token)
        raise ExpandedWorkflowError("unknown session action")

    if action == "tool_call":
        from research_core.tool_catalog import ToolCall

        tool_name = _require(payload, "tool_name")
        arguments = _dict(payload.get("arguments"))
        token = authority.issue(
            principal_id=principal,
            role="RESEARCHER",
            engagement_id=engagement_id,
            ttl_seconds=300,
        )
        catalog = system["tool_catalog"]
        grant_id = catalog.issue_grant(
            identity_token=token,
            engagement_id=engagement_id,
            tool_name=tool_name,
            arguments=arguments,
        )
        result = catalog.call(
            ToolCall(
                engagement_id=engagement_id,
                tool_name=tool_name,
                purpose=str(payload.get("purpose") or "researcher-requested shared tool call"),
                authorization_reference="opencode-primary-agent",
                grant_id=grant_id,
                identity_token=token,
                arguments=arguments,
            )
        )
        return {
            "status": result.status,
            "tool_name": result.tool_name,
            "data": result.data,
            "external_effect": result.external_effect,
        }

    service = system["intervention"]
    token = authority.issue(
        principal_id=principal,
        role="RESEARCHER",
        engagement_id=engagement_id,
        ttl_seconds=300,
    )
    if action == "intervention_list":
        service._authorize(token, engagement_id)
        return service.snapshot(engagement_id)
    if action == "intervention_revise":
        claim_scope = payload.get("claim_scope")
        if claim_scope is not None and not isinstance(claim_scope, dict):
            raise ExpandedWorkflowError("claim_scope must be a JSON object")
        return service.revise_from_action(
            engagement_id,
            _require(payload, "action_id"),
            token=token,
            claim=_require(payload, "claim"),
            confidence=str(payload.get("confidence") or "MEDIUM"),
            rationale=_require(payload, "rationale"),
            evidence_ids=[str(i) for i in _list(payload.get("evidence_ids")) if str(i).strip()] or None,
            claim_scope=claim_scope,
        )
    if action == "intervention_reject":
        return service.reject_action(
            engagement_id,
            _require(payload, "action_id"),
            token=token,
            reason=_require(payload, "reason"),
        )
    if action == "intervention_reopen":
        evidence_ids = [str(i) for i in _list(payload.get("evidence_ids")) if str(i).strip()]
        if not evidence_ids:
            raise ExpandedWorkflowError("evidence_ids is required to reopen a hypothesis")
        return service.reopen_hypothesis(
            engagement_id,
            _require(payload, "hypothesis_id"),
            token=token,
            new_evidence_ids=evidence_ids,
            rationale=_require(payload, "rationale"),
        )
    if action in {"intervention_split", "intervention_merge"}:
        if action == "intervention_split":
            evidence_hypothesis = system["evidence_hypothesis"]
            evidence_ids = [str(i) for i in _list(payload.get("evidence_ids")) if str(i).strip()]
            if not evidence_ids:
                raise ExpandedWorkflowError("evidence_ids is required for split")
            children = []
            for child in _list(payload.get("children")):
                if isinstance(child, dict):
                    title = str(child.get("title") or "").strip()
                    claim = str(child.get("claim") or "").strip()
                else:
                    text = str(child)
                    if "::" not in text:
                        raise ExpandedWorkflowError("split children must be title::claim objects or strings")
                    title, claim = text.split("::", 1)
                    title, claim = title.strip(), claim.strip()
                if not title or not claim:
                    raise ExpandedWorkflowError("split children require title and claim")
                children.append({"title": title, "claim": claim})
            if not children:
                raise ExpandedWorkflowError("children is required for split")
            return evidence_hypothesis.apply_split(
                _require(payload, "hypothesis_id"),
                token=token,
                evidence_ids=evidence_ids,
                children=children,
                rationale=_require(payload, "rationale"),
            )
        evidence_hypothesis = system["evidence_hypothesis"]
        evidence_ids = [str(i) for i in _list(payload.get("evidence_ids")) if str(i).strip()]
        hypothesis_ids = [str(i) for i in _list(payload.get("hypothesis_ids")) if str(i).strip()]
        if not evidence_ids or len(hypothesis_ids) < 2:
            raise ExpandedWorkflowError("merge requires evidence_ids and at least two hypothesis_ids")
        return evidence_hypothesis.apply_merge(
            hypothesis_ids,
            token=token,
            evidence_ids=evidence_ids,
            title=_require(payload, "title"),
            claim=_require(payload, "claim"),
            confidence=str(payload.get("confidence") or "MEDIUM"),
            rationale=_require(payload, "rationale"),
        )
    if action == "intervention_resolve_objection":
        return service.resolve_objection(
            engagement_id,
            _require(payload, "objection_id"),
            token=token,
            resolution=_require(payload, "resolution"),
        )
    if action == "knowledge_feedback":
        return service.record_learning_feedback(
            engagement_id,
            token=token,
            knowledge_id=_require(payload, "knowledge_id"),
            decision=_require(payload, "decision"),
            reason=_require(payload, "reason"),
            investigation_id=str(payload.get("investigation_id") or "").strip() or None,
            hypothesis_id=str(payload.get("hypothesis_id") or "").strip() or None,
        )
    raise ExpandedWorkflowError(
        "unknown researcher action; use intervention_*/session_*/knowledge_feedback/tool_call"
    )

def specialist_manage(
    store: Store,
    data_dir: Path,
    payload: dict[str, Any],
) -> dict[str, Any]:
    from research_core.provider_readiness import SpecialistRoster

    action = str(payload.get("action") or "list").strip().lower()
    service = _specialist_service(store, data_dir)
    if action == "definitions":
        return {
            "specialists": service.definitions(),
            "provider_roster": SpecialistRoster().list(),
            "execution_authority": False,
        }
    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    if action == "list":
        return {
            "engagement_id": engagement_id,
            "assignments": service.list_assignments(engagement_id),
            "work_products": service.list_work_products(engagement_id),
            "execution_authority": False,
        }
    if action == "assign":
        feature_id = _require(payload, "feature_id")
        feature = store.get_feature(feature_id)
        if feature is None or str(feature["engagement_id"]) != engagement_id:
            raise ExpandedWorkflowError("Feature is not in this Engagement")
        classes = [
            str(item).strip().upper()
            for item in _list(payload.get("function_classes"))
            if str(item).strip()
        ]
        if not classes:
            # Derive function classes from verified feature Evidence when absent.
            try:
                feature_payload = json.loads(
                    service.evidence_store.read_verified(
                        str(feature["evidence_id"]),
                        accessor="specialist-assignment",
                        purpose="derive-function-classes",
                    )
                )
                classes = sorted(
                    {
                        str(endpoint.get("function_class") or "").strip().upper()
                        for endpoint in feature_payload.get("endpoints", [])
                        if isinstance(endpoint, dict)
                        and str(endpoint.get("function_class") or "").strip()
                    }
                )
            except Exception:
                classes = []
        if not classes:
            classes = ["GENERIC"]
        assignment = service.assign_for_feature(
            engagement_id,
            feature_id=feature_id,
            function_classes=classes,
            objective=str(payload.get("objective") or f"Investigate {feature['name']}"),
        )
        return {
            "engagement_id": engagement_id,
            "feature_id": feature_id,
            "assigned": assignment,
            "execution_authority": False,
        }
    if action == "produce":
        assignment_id = _require(payload, "assignment_id")
        assignment = store.get_specialist_assignment(assignment_id)
        if assignment is None or str(assignment["engagement_id"]) != engagement_id:
            raise ExpandedWorkflowError("Specialist assignment is not in this Engagement")
        product = service.produce_for_assignment(assignment_id)
        return {"engagement_id": engagement_id, "work_product": product}
    if action == "consume":
        product_ids = [
            str(item).strip()
            for item in _list(payload.get("product_ids"))
            if str(item).strip()
        ]
        if not product_ids:
            raise ExpandedWorkflowError("product_ids is required for consume")
        for product_id in product_ids:
            product = store.get_specialist_work_product(product_id)
            if product is None or str(product["engagement_id"]) != engagement_id:
                raise ExpandedWorkflowError("Specialist work product is not in this Engagement")
        consumed = service.review_and_consume(engagement_id, product_ids)
        return {
            "engagement_id": engagement_id,
            "consumed": consumed,
            "advisory_only": True,
            "execution_authorized": False,
        }
    if action == "set_state":
        assignment_id = _require(payload, "assignment_id")
        assignment = store.get_specialist_assignment(assignment_id)
        if assignment is None or str(assignment["engagement_id"]) != engagement_id:
            raise ExpandedWorkflowError("Specialist assignment is not in this Engagement")
        updated = service.set_state(
            assignment_id,
            state=str(payload.get("state") or "").strip().upper(),
        )
        return {"engagement_id": engagement_id, "assignment": updated}
    if action == "apply_followups":
        from research_core.factory import build_mock_system

        system = build_mock_system(store, data_dir)
        applied = service.apply_follow_up_actions(
            engagement_id, system["hypothesis"]
        )
        return {
            "engagement_id": engagement_id,
            "applied": applied,
            "advisory_only": True,
            "execution_authorized": False,
        }
    raise ExpandedWorkflowError(
        "unknown specialist action; use definitions/list/assign/produce/consume/set_state/apply_followups"
    )


__all__ = [
    "ExpandedWorkflowError",
    "researcher_manage",
    "browser_capture",
    "blindspot_hypotheses",
    "blindspot_review",
    "methodology_hypotheses",
    "methodology_refine",
    "methodology_research",
    "program_discover",
    "program_extract",
    "program_page_text",
    "public_research",
    "research_record_knowledge",
    "specialist_manage",
]
