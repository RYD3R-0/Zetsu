"""Offline reconnaissance inventory import into Zetsu's asset/feature model.

Competitors ingest output from subdomain, DNS, HTTP-probe and port tools. This
module provides the native, dependency-free Zetsu equivalents for operator-
supplied recon artefacts without running external scanners:

* plain host/subdomain lists,
* DNS record JSON or zone-like text records (A/AAAA/CNAME/MX/NS/SRV/CAA/TXT),
* httpx-style JSON/JSONL HTTP observations (URL, status, title, technologies,
  webserver, CNAME and content length),
* Nmap XML port/service observations.

Safety boundaries:

* Import is a local parse; it makes no network request and never contacts a
  DNS resolver or target.
* Only in-scope hosts/URLs are persisted. Out-of-scope entries are counted and
  dropped. URL entries also respect an active reviewed program policy's GET
  permission for the observed path.
* Raw headers, cookies, request/response bodies and DNS TXT values are never
  stored. Evidence carries normalized host/port/technology/status facts only.
* Observations are linked to the same Asset -> Application -> Feature graph,
  Evidence store, Leads and relationships used by live recon, and can trigger
  the existing bounded ResearchReentryService to create investigations and
  hypotheses for new Features. Nothing here creates a finding or grants
  execution authority.
"""
from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from research_core.domain import ScopeStatus, parse_target_url
from research_core.entities import AssetEligibility, AssetKind, AssetScopeStatus
from research_core.policy import classify_scope_status
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import EvidenceStore, Store

MAX_ARTIFACT_BYTES = 20 * 1024 * 1024
MAX_ENTRIES = 10000
MAX_EVIDENCE_ENTRIES = 2000
MAX_LABEL_CHARS = 160
MAX_HOST_CHARS = 253
MAX_PATH_CHARS = 1024
MAX_TITLE_CHARS = 160
MAX_VALUE_CHARS = 240
MAX_TECHNOLOGIES = 20

_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DNS_RECORD_TYPES = frozenset(
    {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV", "CAA"}
)
_DNS_LINE = re.compile(
    r"^\s*([^\s]+)\s+(?:IN\s+)?(A|AAAA|CNAME|MX|NS|TXT|SRV|CAA)\s+(.+?)\s*$",
    re.IGNORECASE,
)
_SAFE_METHOD = re.compile(r"^[A-Z][A-Z0-9_-]{0,15}$")


def _clean(value: object, *, limit: int = MAX_VALUE_CHARS) -> str:
    text = "".join(
        character
        for character in str(value if value is not None else "").strip()
        if ord(character) >= 32 and ord(character) != 127
    )
    return text[:limit]


def _normalise_host(value: object) -> str:
    raw = _clean(value, limit=MAX_HOST_CHARS + 8).lower().rstrip(".")
    if not raw or len(raw) > MAX_HOST_CHARS:
        return ""
    if "/" in raw or "@" in raw or "\\" in raw or any(ch.isspace() for ch in raw):
        return ""
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        address = None
    if address is not None:
        return str(address)
    if ":" in raw or ".." in raw or raw.startswith("-") or raw.endswith("-"):
        return ""
    labels = raw.split(".")
    if any(not label or not _HOST_LABEL.fullmatch(label) for label in labels):
        return ""
    return raw


def _origin_for_host(host: str, *, scheme: str = "https", port: int | None = None) -> str:
    literal = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    if port and int(port) != default:
        return f"{scheme}://{literal}:{int(port)}"
    return f"{scheme}://{literal}"


def _parse_port(value: object) -> int | None:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _parse_url(value: object) -> dict[str, str] | None:
    raw = _clean(value, limit=4096)
    if not raw:
        return None
    try:
        split = urlsplit(raw)
    except ValueError:
        return None
    if split.scheme not in {"http", "https"} or not split.netloc:
        return None
    host = _normalise_host(split.hostname or "")
    if not host:
        return None
    try:
        port = split.port
    except ValueError:
        return None
    path = split.path or "/"
    if not path.startswith("/") or len(path) > MAX_PATH_CHARS:
        return None
    params = sorted(
        {
            name.strip()[:80]
            for name, _val in parse_qsl(split.query, keep_blank_values=True)
            if name.strip()
        }
    )[:80]
    origin = _origin_for_host(host, scheme=split.scheme, port=port)
    return {
        "host": host,
        "scheme": split.scheme,
        "port": str(port or (443 if split.scheme == "https" else 80)),
        "origin": origin,
        "url": origin + path,
        "path": path,
        "params": params,  # type: ignore[dict-item]
    }


def _looks_like_host(value: object) -> bool:
    text = str(value or "").strip()
    if not text or "://" in text or "/" in text or "?" in text or "#" in text:
        return False
    return bool(_normalise_host(text))


def _is_httpx_record(item: object) -> bool:
    if not isinstance(item, dict):
        return False
    if any(key in item for key in ("openapi", "swagger", "log", "data", "query")):
        return False
    has_target = bool(item.get("url") or item.get("host") or item.get("input"))
    has_httpx_shape = any(
        key in item
        for key in (
            "status_code",
            "tech",
            "webserver",
            "scheme",
            "content_length",
            "cname",
            "title",
            "words",
            "lines",
            "status",
        )
    )
    return has_target and has_httpx_shape


def _dns_record_type(item: dict[str, object]) -> str:
    raw = str(item.get("record_type") or item.get("type") or "").strip().upper()
    return raw if raw in _DNS_RECORD_TYPES else ""


def _is_dns_record(item: object) -> bool:
    if not isinstance(item, dict):
        return False
    return bool(
        _dns_record_type(item)
        and (item.get("host") or item.get("name") or item.get("domain"))
    )


def detect_inventory_kind(data: bytes | str, *, name: str = "") -> str:
    """Detect a supported recon inventory artefact, or return an empty string."""
    if isinstance(data, bytes):
        if len(data) > MAX_ARTIFACT_BYTES:
            return ""
        if b"\x00" in data[:4096]:
            return ""
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return ""
    else:
        text = str(data)
        if len(text.encode("utf-8", errors="ignore")) > MAX_ARTIFACT_BYTES:
            return ""
    suffix = Path(str(name)).suffix.lower()
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        return ""
    if stripped.startswith("<"):
        if re.search(r"<nmaprun(?:\s|>)", stripped[:8192], re.IGNORECASE):
            return "nmap_xml"
        return ""
    if stripped.startswith(("{", "[")):
        # Whole-document JSON (httpx record, DNS record, or a list of either).
        try:
            document = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            document = None
        if document is not None:
            candidates: list[object]
            if isinstance(document, dict):
                if isinstance(document.get("records"), list):
                    candidates = list(document["records"])
                elif isinstance(document.get("records"), dict):
                    candidates = [
                        {"host": host, **(item if isinstance(item, dict) else {})}
                        for host, item in document["records"].items()
                    ]
                else:
                    candidates = [document]
            elif isinstance(document, list):
                candidates = list(document)
            else:
                candidates = []
            nonempty = [item for item in candidates if item is not None]
            if nonempty and all(isinstance(item, str) for item in nonempty):
                if all(_looks_like_host(item) for item in nonempty):
                    return "host_list_json"
                return ""
            if nonempty and all(_is_httpx_record(item) for item in nonempty):
                return "httpx_json"
            if nonempty and all(_is_dns_record(item) for item in nonempty):
                return "dns_json"
            # Fall through to JSONL parsing for line-delimited objects.
        # JSONL: each non-empty line is a complete JSON object/array.
        lines = [line.strip() for line in stripped.splitlines() if line.strip()]
        objects: list[object] = []
        parsed_all = True
        for line in lines[:200]:
            try:
                objects.append(json.loads(line))
            except (json.JSONDecodeError, ValueError):
                parsed_all = False
                break
        if parsed_all and objects:
            if all(_is_httpx_record(item) for item in objects):
                return "httpx_jsonl"
            if all(_is_dns_record(item) for item in objects):
                return "dns_jsonl"
        return ""
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith(("#", ";"))
    ]
    if not lines:
        return ""
    if all(_DNS_LINE.match(line) for line in lines[:50]):
        return "dns_records_text"
    if suffix in {".txt", ".lst", ".list", ".hosts", ".subdomains"}:
        if any(_looks_like_host(line.split(",")[0]) for line in lines[:200]):
            return "subdomain_list"
        return ""
    if len(lines) > 1 and all(
        _looks_like_host(line.split(",")[0]) for line in lines[:200]
    ):
        return "subdomain_list"
    return ""


def _safe_xml_root(data: bytes) -> ET.Element:
    if data[:4] in {
        b"\xff\xfe\x00\x00",
        b"\x00\x00\xfe\xff",
        b"\xff\xfe",
        b"\xfe\xff",
    }:
        raise ValueError("UTF-16/UTF-32 XML is not supported; export UTF-8 XML")
    if b"\x00" in data[:4096]:
        raise ValueError("XML contains NUL bytes; export UTF-8 XML")
    try:
        probe = expat.ParserCreate()
        probe.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

        def refuse(*_args: object) -> None:
            raise ValueError("XML with a DTD or entity declaration is not supported")

        probe.StartDoctypeDeclHandler = refuse
        probe.EntityDeclHandler = refuse
        probe.UnparsedEntityDeclHandler = refuse
        probe.ExternalEntityRefHandler = refuse
        probe.Parse(bytes(data), True)
    except expat.ExpatError as exc:
        raise ValueError("artefact is not valid XML") from exc
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValueError("artefact is not valid XML") from exc


def _local_tag(value: object) -> str:
    return str(value or "").rsplit("}", 1)[-1].lower()


@dataclass
class ParsedInventory:
    kind: str
    entries: list[dict[str, object]] = field(default_factory=list)
    counts: dict[str, int] = field(
        default_factory=lambda: {
            "entries_seen": 0,
            "invalid": 0,
            "truncated": 0,
            "records_skipped": 0,
        }
    )
    notes: list[str] = field(default_factory=list)


def _append_entry(
    parsed: ParsedInventory, entry: dict[str, object]
) -> None:
    parsed.counts["entries_seen"] += 1
    if len(parsed.entries) >= MAX_ENTRIES:
        parsed.counts["truncated"] += 1
        return
    parsed.entries.append(entry)


def _parse_host_list(text: str, kind: str) -> ParsedInventory:
    parsed = ParsedInventory(kind=kind)
    raw_entries: list[object]
    if kind == "host_list_json":
        loaded = json.loads(text)
        raw_entries = list(loaded) if isinstance(loaded, list) else []
    else:
        raw_entries = [
            line.split(",", 1)[0].strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith(("#", ";"))
        ]
    for raw in raw_entries:
        host = _normalise_host(raw)
        if not host:
            parsed.counts["invalid"] += 1
            continue
        _append_entry(
            parsed,
            {
                "kind": "subdomain",
                "host": host,
                "origin": _origin_for_host(host),
                "scheme": "https",
                "port": "443",
            },
        )
    return parsed


def _record_targets(record: dict[str, object]) -> list[dict[str, object]]:
    raw_values: list[object] = []
    for key in ("value", "target", "address", "addresses", "data", "content"):
        value = record.get(key)
        if isinstance(value, list):
            raw_values.extend(value)
        elif value not in (None, ""):
            raw_values.append(value)
    results: list[dict[str, object]] = []
    for raw in raw_values[:120]:
        text = _clean(raw, limit=MAX_VALUE_CHARS)
        if not text:
            continue
        record_type = str(record.get("record_type") or record.get("type") or "").upper()
        endpoint = {
            "target": text,
            "record_type": record_type,
        }
        if record_type in {"A", "AAAA"}:
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                continue
            endpoint["target"] = str(address)
            endpoint["address_family"] = "ipv6" if address.version == 6 else "ipv4"
        elif record_type in {"MX", "SRV"}:
            parts = text.split()
            port = _parse_port(record.get("port"))
            if record_type == "MX" and len(parts) == 2 and parts[0].isdigit():
                endpoint["priority"] = int(parts[0])
                text = parts[1]
            elif record_type == "SRV" and len(parts) == 4 and parts[2].isdigit():
                port = _parse_port(parts[2])
                endpoint["priority"] = int(parts[0]) if parts[0].isdigit() else 0
                endpoint["weight"] = int(parts[1]) if parts[1].isdigit() else 0
                text = parts[3]
            hostish = _normalise_host(text)
            endpoint["target"] = hostish or text[:MAX_VALUE_CHARS]
            if port is not None:
                endpoint["port"] = port
        elif record_type in {"CNAME", "NS", "CAA"}:
            # CAA values include flags/tag/issuer; keep bounded normalized text.
            hostish = _normalise_host(text)
            endpoint["target"] = hostish or text[:MAX_VALUE_CHARS]
        elif record_type == "TXT":
            endpoint["target"] = ""
            endpoint["txt_present"] = True
            declared = record.get("txt_length")
            try:
                endpoint["txt_length"] = max(0, int(declared))
            except (TypeError, ValueError):
                endpoint["txt_length"] = len(text)
        results.append(endpoint)
    return results


def _parse_dns_records(
    kind: str, *, text: str = "", data: object = None
) -> ParsedInventory:
    parsed = ParsedInventory(kind=kind)
    records: list[dict[str, object]] = []
    if data is not None:
        if isinstance(data, dict) and isinstance(data.get("records"), list):
            records = [item for item in data["records"] if isinstance(item, dict)]
        elif isinstance(data, dict) and isinstance(data.get("records"), dict):
            for host, value in data["records"].items():
                if isinstance(value, dict):
                    records.append({"host": host, **value})
                elif isinstance(value, list):
                    records.append({"host": host, "value": value})
        elif isinstance(data, list):
            records = [item for item in data if isinstance(item, dict)]
        elif isinstance(data, dict):
            records = [data]
    elif kind in {"dns_jsonl"}:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                parsed.counts["invalid"] += 1
                continue
            if isinstance(item, dict):
                records.append(item)
            else:
                parsed.counts["invalid"] += 1
    else:
        for line in text.splitlines():
            match = _DNS_LINE.match(line.strip())
            if not match:
                if line.strip() and not line.strip().startswith(("#", ";")):
                    parsed.counts["invalid"] += 1
                continue
            host = _normalise_host(match.group(1))
            record_type = match.group(2).upper()
            value = match.group(3).strip()
            if not host:
                parsed.counts["invalid"] += 1
                continue
            if record_type == "TXT":
                # Preserve only length; TXT often carries verification secrets.
                records.append(
                    {
                        "host": host,
                        "record_type": "TXT",
                        "value": "",
                        "txt_length": len(value),
                    }
                )
            else:
                records.append(
                    {"host": host, "record_type": record_type, "value": value}
                )
    for record in records:
        record_type = _dns_record_type(record)
        host = _normalise_host(
            record.get("host") or record.get("name") or record.get("domain")
        )
        if not record_type or not host:
            parsed.counts["invalid"] += 1
            continue
        targets = _record_targets(record)
        if not targets:
            parsed.counts["records_skipped"] += 1
            continue
        for target in targets:
            _append_entry(
                parsed,
                {
                    "kind": "dns",
                    "host": host,
                    "origin": _origin_for_host(host),
                    "record_type": record_type,
                    **target,
                },
            )
    return parsed


def _tech_list(value: object) -> list[str]:
    if isinstance(value, dict):
        raw = list(value.keys())
    elif isinstance(value, (list, tuple)):
        raw = list(value)
    elif value in (None, ""):
        raw = []
    else:
        raw = [value]
    result: list[str] = []
    for item in raw[: MAX_TECHNOLOGIES * 2]:
        if isinstance(item, dict):
            item = item.get("name") or item.get("technology") or ""
        text = _clean(item, limit=60)
        if text and text not in result:
            result.append(text)
        if len(result) >= MAX_TECHNOLOGIES:
            break
    return result


def _httpx_entry(record: dict[str, object]) -> dict[str, object] | None:
    url_value = record.get("url") or record.get("input") or ""
    parsed_url = _parse_url(url_value) if url_value else None
    if parsed_url is None:
        host = _normalise_host(record.get("host") or record.get("hostname"))
        if not host:
            return None
        scheme = str(record.get("scheme") or "https").strip().lower()
        if scheme not in {"http", "https"}:
            scheme = "https"
        port = _parse_port(record.get("port"))
        origin = _origin_for_host(host, scheme=scheme, port=port)
        parsed_url = {
            "host": host,
            "scheme": scheme,
            "port": str(port or (443 if scheme == "https" else 80)),
            "origin": origin,
            "url": origin + "/",
            "path": "/",
            "params": [],  # type: ignore[dict-item]
        }
    status_value = record.get("status_code", record.get("status", 0))
    try:
        status = int(status_value or 0)
    except (TypeError, ValueError):
        status = 0
    try:
        content_length = int(record.get("content_length") or 0)
    except (TypeError, ValueError):
        content_length = 0
    method = str(record.get("method") or "GET").strip().upper()
    if not _SAFE_METHOD.fullmatch(method):
        method = "GET"
    entry: dict[str, object] = {
        "kind": "http",
        "host": parsed_url["host"],
        "origin": parsed_url["origin"],
        "scheme": parsed_url["scheme"],
        "port": parsed_url["port"],
        "url": parsed_url["url"],
        "path": parsed_url["path"],
        "params": parsed_url["params"],
        "method": method,
        "status": status,
        "content_length": max(0, content_length),
        "title": _clean(record.get("title"), limit=MAX_TITLE_CHARS),
        "technologies": _tech_list(record.get("tech") or record.get("technologies")),
        "webserver": _clean(record.get("webserver"), limit=100),
        "cname": _normalise_host(record.get("cname")),
    }
    return entry


def _parse_httpx(kind: str, *, text: str) -> ParsedInventory:
    parsed = ParsedInventory(kind=kind)
    documents: list[dict[str, object]] = []
    try:
        loaded = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        loaded = None
        if kind == "httpx_json":
            raise ValueError("httpx JSON artefact is not valid JSON")
    if loaded is not None:
        if isinstance(loaded, dict):
            documents.append(loaded)
        elif isinstance(loaded, list):
            documents.extend(item for item in loaded if isinstance(item, dict))
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                parsed.counts["invalid"] += 1
                continue
            if isinstance(item, dict):
                documents.append(item)
            else:
                parsed.counts["invalid"] += 1
    if not documents:
        raise ValueError("httpx inventory artefact contains no JSON records")
    for document in documents:
        entry = _httpx_entry(document)
        if entry is None:
            parsed.counts["invalid"] += 1
            continue
        _append_entry(parsed, entry)
    return parsed


def _parse_nmap_xml(data: bytes | str) -> ParsedInventory:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    root = _safe_xml_root(raw)
    if _local_tag(root.tag) != "nmaprun":
        raise ValueError("XML is not an nmaprun document")
    parsed = ParsedInventory(kind="nmap_xml")
    for host_node in root.iter():
        if _local_tag(host_node.tag) != "host":
            continue
        addresses: list[str] = []
        for address_node in host_node:
            if _local_tag(address_node.tag) != "address":
                continue
            address_type = str(address_node.attrib.get("addrtype") or "").lower()
            if address_type not in {"ipv4", "ipv6"}:
                continue
            normalized = _normalise_host(address_node.attrib.get("addr"))
            if normalized:
                addresses.append(normalized)
        hostnames: list[str] = []
        for child in host_node:
            if _local_tag(child.tag) != "hostnames":
                continue
            for name_node in child:
                if _local_tag(name_node.tag) != "hostname":
                    continue
                normalized = _normalise_host(name_node.attrib.get("name"))
                if normalized and normalized not in hostnames:
                    hostnames.append(normalized)
        host = hostnames[0] if hostnames else (addresses[0] if addresses else "")
        if not host:
            parsed.counts["invalid"] += 1
            continue
        open_ports = 0
        for child in host_node:
            if _local_tag(child.tag) != "ports":
                continue
            for port_node in child:
                if _local_tag(port_node.tag) != "port":
                    continue
                protocol = str(port_node.attrib.get("protocol") or "tcp").lower()
                port = _parse_port(port_node.attrib.get("portid"))
                if port is None or protocol not in {"tcp", "udp"}:
                    parsed.counts["records_skipped"] += 1
                    continue
                state = ""
                service: dict[str, str] = {}
                for part in port_node:
                    tag = _local_tag(part.tag)
                    if tag == "state":
                        state = str(part.attrib.get("state") or "").lower()
                    elif tag == "service":
                        service = {
                            "service": _clean(part.attrib.get("name"), limit=80),
                            "product": _clean(part.attrib.get("product"), limit=100),
                            "version": _clean(part.attrib.get("version"), limit=60),
                        }
                if state != "open":
                    parsed.counts["records_skipped"] += 1
                    continue
                open_ports += 1
                _append_entry(
                    parsed,
                    {
                        "kind": "service",
                        "host": host,
                        "origin": _origin_for_host(host),
                        "port": port,
                        "protocol": protocol,
                        "addresses": addresses[:8],
                        "hostnames": hostnames[:8],
                        **service,
                    },
                )
        if open_ports == 0:
            # A live host with no open port is still useful asset intelligence.
            _append_entry(
                parsed,
                {
                    "kind": "subdomain",
                    "host": host,
                    "origin": _origin_for_host(host),
                    "addresses": addresses[:8],
                    "hostnames": hostnames[:8],
                    "note": "nmap host with no open TCP/UDP ports recorded",
                },
            )
    return parsed


def parse_inventory_artifact(
    raw: bytes | str, *, kind: str, name: str = ""
) -> ParsedInventory:
    if kind == "nmap_xml":
        return _parse_nmap_xml(raw)
    text = raw if isinstance(raw, str) else raw.decode("utf-8")
    if kind in {"subdomain_list", "host_list_json"}:
        return _parse_host_list(text, kind)
    if kind == "httpx_jsonl":
        return _parse_httpx(kind, text=text)
    if kind == "httpx_json":
        return _parse_httpx(kind, text=text)
    if kind in {"dns_json", "dns_jsonl", "dns_records_text"}:
        if kind == "dns_records_text":
            return _parse_dns_records(kind, text=text)
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            data = None
        return _parse_dns_records(kind, text=text, data=data)
    raise ValueError("unsupported recon inventory artefact kind")


class ReconInventoryService:
    """Persist an operator-supplied recon inventory into Zetsu's graph."""

    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def _scope_status(self, rules: list, entry: dict[str, object]) -> ScopeStatus | None:
        try:
            if entry.get("kind") == "http":
                target = parse_target_url(str(entry.get("url") or ""))
            else:
                host = str(entry.get("host") or "")
                origin = str(entry.get("origin") or _origin_for_host(host))
                target = parse_target_url(origin.rstrip("/") + "/")
        except ValueError:
            return None
        return classify_scope_status(rules, target)

    def import_artifact(
        self,
        engagement_id: str,
        *,
        path: Path | str,
        label: str = "",
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Recon inventory import requires an existing Engagement")
        rules = self.store.get_active_scope_rules(engagement_id)
        if not rules:
            raise PermissionError(
                "Recon inventory import requires at least one active scope rule"
            )
        source_path = Path(path)
        try:
            size = source_path.stat().st_size
        except OSError as exc:
            raise ValueError(
                f"recon inventory could not be read: {type(exc).__name__}"
            ) from exc
        if size > MAX_ARTIFACT_BYTES:
            raise ValueError(
                f"recon inventory exceeds the {MAX_ARTIFACT_BYTES}-byte import limit"
            )
        try:
            raw = source_path.read_bytes()
        except OSError as exc:
            raise ValueError(
                f"recon inventory could not be read: {type(exc).__name__}"
            ) from exc
        kind = detect_inventory_kind(raw, name=source_path.name)
        if not kind:
            raise ValueError("artefact is not a recognized recon inventory format")
        artifact_label = (
            _clean(label or source_path.name or "recon-inventory", limit=MAX_LABEL_CHARS)
            or "recon-inventory"
        )
        import hashlib

        digest = hashlib.sha256(raw).hexdigest()
        parsed = parse_inventory_artifact(
            raw, kind=kind, name=source_path.name
        )
        policy = ProgramPolicyIngestor(self.store)
        has_policy = policy.active_policy(engagement_id) is not None
        accepted: list[dict[str, object]] = []
        out_of_scope = 0
        invalid = 0
        policy_refused = 0
        for entry in parsed.entries:
            status = self._scope_status(rules, entry)
            if status is not ScopeStatus.IN_SCOPE:
                out_of_scope += 1
                continue
            if entry.get("kind") == "http" and has_policy:
                permitted, _reason = policy.permits(
                    engagement_id,
                    host=str(entry.get("host") or ""),
                    method=str(entry.get("method") or "GET"),
                    path=str(entry.get("path") or "/"),
                )
                if not permitted:
                    policy_refused += 1
                    continue
            accepted.append(entry)
        if not accepted:
            return {
                "engagement_id": engagement_id,
                "artifact_label": artifact_label,
                "formats": [f"recon-inventory:{kind}"],
                "inventory_kind": kind,
                "sha256": digest,
                "entries_seen": parsed.counts["entries_seen"],
                "entries_imported": 0,
                "assets": 0,
                "applications": 0,
                "features_mapped": 0,
                "leads_created": 0,
                "relationships_recorded": 0,
                "evidence_id": "",
                "skipped": {
                    "out_of_scope": out_of_scope,
                    "policy_refused": policy_refused,
                    "invalid": parsed.counts["invalid"] + invalid,
                    "records_skipped": parsed.counts["records_skipped"],
                    "truncated": parsed.counts["truncated"],
                },
                "counts": {
                    "subdomains": 0,
                    "dns_records": 0,
                    "http_endpoints": 0,
                    "services": 0,
                },
                "notes": parsed.notes,
                "network_request_sent": False,
                "observed_by_zetsu": False,
            }
        evidence_entries = accepted[:MAX_EVIDENCE_ENTRIES]
        counts = {
            "subdomains": sum(1 for e in accepted if e["kind"] == "subdomain"),
            "dns_records": sum(1 for e in accepted if e["kind"] == "dns"),
            "http_endpoints": sum(1 for e in accepted if e["kind"] == "http"),
            "services": sum(1 for e in accepted if e["kind"] == "service"),
        }
        payload = {
            "schema_version": 1,
            "inventory_kind": kind,
            "artifact_label": artifact_label,
            "sha256": digest,
            "source": "operator-supplied-recon-artifact",
            "observed_by_zetsu": False,
            "live_network_request_sent": False,
            "records": evidence_entries,
            "records_total": len(accepted),
            "records_truncated": len(accepted) - len(evidence_entries),
            "counts": counts,
            "security_assumptions": [
                "Operator-supplied reconnaissance inventory; facts are observations, "
                "not independent findings, and no target request was sent by Zetsu."
            ],
        }
        evidence_id, evidence_sha = self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="RECON_INVENTORY_OBSERVATION",
            raw_bytes=json.dumps(payload, sort_keys=True).encode("utf-8"),
            metadata={
                "inventory_kind": kind,
                "sha256": digest,
                "label": artifact_label,
                "observed_by_zetsu": False,
            },
        )
        by_host: dict[str, list[dict[str, object]]] = defaultdict(list)
        for entry in accepted:
            by_host[str(entry["host"])].append(entry)
        existing_application_by_asset = {
            str(item["asset_id"]): item
            for item in self.store.list_applications(engagement_id)
        }
        existing_features = {
            (str(item["application_id"]), str(item["name"]))
            for item in self.store.list_features(engagement_id)
        }
        existing_leads = {
            str(item.get("title") or "")
            for item in self.store.list_leads(engagement_id)
        }
        asset_ids: list[str] = []
        application_ids: list[str] = []
        features_created = 0
        leads_created = 0
        relationships_recorded = 0
        provenance = f"context-import:recon-inventory:{digest[:12]}"

        def _create_lead(title: str, fact: str, category: str) -> int:
            nonlocal leads_created
            if title in existing_leads or len(existing_leads) >= 12000:
                return 0
            self.store.create_lead(
                engagement_id,
                title=title[:160],
                fact=fact[:1500],
                category=category,
                confidence="LOW",
                evidence_ids=[evidence_id],
                future_use=(
                    "Correlate with live recon/browser traffic and test only through "
                    "an authorized hypothesis."
                ),
            )
            existing_leads.add(title)
            leads_created += 1
            return 1

        def _ensure_feature(
            application_id: str, *, name: str, description: str
        ) -> tuple[dict[str, object], bool]:
            nonlocal features_created, relationships_recorded
            key = (application_id, name[:200])
            created = key not in existing_features
            feature = self.store.add_feature(
                engagement_id,
                application_id=application_id,
                name=name[:200],
                description=description[:1500],
                evidence_id=evidence_id,
            )
            if created:
                features_created += 1
                existing_features.add(key)
                self.store.add_relationship(
                    engagement_id,
                    source_type="application",
                    source_id=application_id,
                    target_type="feature",
                    target_id=str(feature["feature_id"]),
                    relationship_type="EXPOSES",
                    provenance=provenance,
                    confidence="MEDIUM",
                )
                relationships_recorded += 1
            return feature, created

        for host in sorted(by_host):
            entries = by_host[host]
            http_entries = [e for e in entries if e["kind"] == "http"]
            technology: list[str] = []
            for entry in entries:
                for tech in entry.get("technologies") or []:
                    text = str(tech)
                    if text and text not in technology:
                        technology.append(text)
                webserver = str(entry.get("webserver") or "")
                if webserver and webserver not in technology:
                    technology.append(webserver)
            scheme = "https"
            if http_entries:
                scheme = str(http_entries[0].get("scheme") or "https")
            asset_origin = _origin_for_host(host, scheme=scheme)
            asset_kind = (
                AssetKind.WEB_APP.value if http_entries else AssetKind.SERVICE.value
            )
            asset = self.store.add_asset(
                engagement_id,
                origin=asset_origin,
                kind=asset_kind,
                scope_status=AssetScopeStatus.IN_SCOPE.value,
                eligibility=AssetEligibility.ELIGIBLE.value,
                source_reference=provenance,
            )
            asset_id = str(asset["asset_id"])
            if asset_id not in asset_ids:
                asset_ids.append(asset_id)
            application = existing_application_by_asset.get(asset_id)
            app_technology = (
                ", ".join(technology[:MAX_TECHNOLOGIES])
                if technology
                else ("HTTP" if http_entries else "DNS/Service")
            )
            application = self.store.add_application(
                engagement_id,
                asset_id=asset_id,
                name=host,
                technology=app_technology[:300],
                evidence_id=evidence_id,
            )
            existing_application_by_asset[asset_id] = application
            application_id = str(application["application_id"])
            if application_id not in application_ids:
                application_ids.append(application_id)
            self.store.add_relationship(
                engagement_id,
                source_type="asset",
                source_id=asset_id,
                target_type="application",
                target_id=application_id,
                relationship_type="HOSTS",
                provenance=provenance,
                confidence="HIGH",
            )
            relationships_recorded += 1

            # HTTP endpoints/observations
            for entry in http_entries:
                method = str(entry.get("method") or "GET")
                path = str(entry.get("path") or "/")
                params = list(entry.get("params") or [])
                feature_name = f"Recon endpoint {method} {path}"
                description = (
                    f"Operator-supplied HTTP observation at {entry.get('origin')}{path} "
                    f"(status {entry.get('status')}, title {entry.get('title') or 'none'}); "
                    "not tested by Zetsu. Parameters observed by name only."
                )
                _feature, created = _ensure_feature(
                    application_id, name=feature_name, description=description
                )
                if created:
                    _create_lead(
                        f"Recon HTTP observation: {method} {path} on {host}",
                        (
                            f"Operator-supplied recon inventory reports {method} "
                            f"{entry.get('origin')}{path} status {entry.get('status')} "
                            f"with {len(params)} named parameter(s) and "
                            f"{len(entry.get('technologies') or [])} technology label(s)."
                        ),
                        "RECON_INVENTORY_HTTP",
                    )

            # DNS/subdomain observations
            for entry in entries:
                if entry["kind"] == "dns":
                    record_type = str(entry.get("record_type") or "")
                    target = str(entry.get("target") or "")
                    feature_name = (
                        f"DNS {record_type} record for {host}"
                        + (f" -> {target}" if target else "")
                    )
                    description = (
                        f"Operator-supplied DNS record {record_type} observed for {host}"
                        + (f" targeting {target}" if target else "")
                        + (
                            f" (TXT length {entry.get('txt_length')} only; value withheld)."
                            if record_type == "TXT"
                            else "."
                        )
                    )
                    _feature, created = _ensure_feature(
                        application_id, name=feature_name, description=description
                    )
                    if created:
                        _create_lead(
                            f"Recon DNS observation: {record_type} {host}",
                            (
                                f"Operator-supplied DNS inventory records a {record_type} "
                                f"entry for in-scope host {host}"
                                + (f" with target {target}." if target else ".")
                            ),
                            "RECON_INVENTORY_DNS",
                        )
                elif entry["kind"] == "subdomain":
                    feature_name = f"Discovered asset {host}"
                    description = (
                        "Operator-supplied asset/subdomain inventory discovered host "
                        f"{host}."
                    )
                    _feature, created = _ensure_feature(
                        application_id, name=feature_name, description=description
                    )
                    if created:
                        _create_lead(
                            f"Recon asset observation: {host}",
                            (
                                f"Operator-supplied inventory discovered in-scope host "
                                f"{host}."
                            ),
                            "RECON_INVENTORY_SUBDOMAIN",
                        )
                elif entry["kind"] == "service":
                    port = entry.get("port")
                    protocol = str(entry.get("protocol") or "tcp")
                    service_name = str(entry.get("service") or "")
                    product = str(entry.get("product") or "")
                    version = str(entry.get("version") or "")
                    detail = "/".join(
                        item for item in (service_name, product, version) if item
                    )
                    feature_name = f"Service {protocol}/{port} on {host}"
                    description = (
                        f"Operator-supplied port observation: {protocol}/{port} open on "
                        f"{host}"
                        + (f" ({detail})" if detail else "")
                        + "; not tested by Zetsu."
                    )
                    _feature, created = _ensure_feature(
                        application_id, name=feature_name, description=description
                    )
                    if created:
                        _create_lead(
                            f"Recon service observation: {protocol}/{port} on {host}",
                            (
                                f"Operator-supplied port inventory reports {protocol}/"
                                f"{port} open on {host}"
                                + (f" with service {detail}." if detail else ".")
                            ),
                            "RECON_INVENTORY_SERVICE",
                        )

        summary = {
            "engagement_id": engagement_id,
            "artifact_label": artifact_label,
            "formats": [f"recon-inventory:{kind}"],
            "inventory_kind": kind,
            "sha256": digest,
            "entries_seen": parsed.counts["entries_seen"],
            "entries_imported": len(accepted),
            "assets": len(asset_ids),
            "asset_ids": asset_ids,
            "applications": len(application_ids),
            "application_ids": application_ids,
            "features_mapped": features_created,
            "leads_created": leads_created,
            "relationships_recorded": relationships_recorded,
            "evidence_id": evidence_id,
            "evidence_sha256": evidence_sha,
            "skipped": {
                "out_of_scope": out_of_scope,
                "policy_refused": policy_refused,
                "invalid": parsed.counts["invalid"] + invalid,
                "records_skipped": parsed.counts["records_skipped"],
                "truncated": parsed.counts["truncated"],
            },
            "skipped_out_of_scope": out_of_scope,
            "skipped_policy_refused": policy_refused,
            "counts": counts,
            "notes": parsed.notes,
            "records_truncated_in_evidence": max(
                0, len(accepted) - len(evidence_entries)
            ),
            "network_request_sent": False,
            "observed_by_zetsu": False,
        }
        self.store.publish_event(
            engagement_id,
            event_type="RECON_INVENTORY_IMPORTED",
            aggregate_type="evidence",
            aggregate_id=evidence_id,
            payload={
                "inventory_kind": kind,
                "entries_imported": len(accepted),
                "assets": len(asset_ids),
                "features_created": features_created,
                "leads_created": leads_created,
                "out_of_scope": out_of_scope,
                "policy_refused": policy_refused,
                "network_request_sent": False,
            },
        )
        return summary


__all__ = [
    "MAX_ARTIFACT_BYTES",
    "ParsedInventory",
    "ReconInventoryService",
    "detect_inventory_kind",
    "parse_inventory_artifact",
]
