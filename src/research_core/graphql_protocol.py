"""Trusted GraphQL request classification.

GraphQL operation semantics are derived from the request document itself and
validated against the synthetic schema. Separate caller-supplied labels (such as
``X-Mock-GraphQL-Operation`` or ``OperationIntent.protocol``) are never trusted
to establish that a state-changing mutation is a read-only query. Conflicting,
ambiguous, or malformed documents fail closed.

The parser is intentionally small: it supports the deterministic subset used by
the mock GraphQL runtime (one operation, one root field, optional aliases,
arguments, directives, and nested selections). Unsupported GraphQL constructs
are rejected rather than guessed. No network or external parser is used.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import StrEnum

from research_core.domain import OperationClass, OperationIntent

GRAPHQL_SCHEMA_VERSION = 1
QUERY_DOCUMENT_HEADER = "x-mock-graphql-query"
OPERATION_NAME_HEADER = "x-mock-graphql-operation-name"
LEGACY_OPERATION_HEADER = "x-mock-graphql-operation"
LEGACY_FIELD_HEADER = "x-mock-graphql-field"
GRAPHQL_PROTOCOL = "GRAPHQL_QUERY"

# Standard bounded introspection operation used by the governed
# ``live graphql-introspect`` workflow. The exact body/query is recognized here
# so a POST introspection request can be validated as a read-only Query while
# still requiring STATE_CHANGING approval at the HTTP method boundary.
GRAPHQL_INTROSPECTION_OPERATION = "ZetsuIntrospection"
GRAPHQL_INTROSPECTION_QUERY = """query ZetsuIntrospection {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          description
          type { ...TypeRef }
          defaultValue
        }
        type { ...TypeRef }
        isDeprecated
        deprecationReason
      }
      inputFields {
        name
        description
        type { ...TypeRef }
        defaultValue
      }
      interfaces { kind name }
      enumValues(includeDeprecated: true) {
        name
        description
        isDeprecated
        deprecationReason
      }
      possibleTypes { kind name }
    }
    directives {
      name
      description
      locations
      args {
        name
        description
        type { ...TypeRef }
        defaultValue
      }
    }
  }
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
      }
    }
  }
}
"""


def is_standard_introspection_request(body: bytes | str) -> bool:
    """Return True only for the exact standard introspection JSON body."""
    if not isinstance(body, (bytes, bytearray, str)):
        return False
    raw = body.decode("utf-8", errors="strict") if isinstance(body, (bytes, bytearray)) else str(body)
    if len(raw) > 32 * 1024:
        return False
    try:
        document = json.loads(raw)
    except (TypeError, ValueError, json.JSONDecodeError):
        return False
    if not isinstance(document, dict):
        return False
    if set(document) - {"query", "operationName", "variables"}:
        return False
    if document.get("operationName") != GRAPHQL_INTROSPECTION_OPERATION:
        return False
    if document.get("query") != GRAPHQL_INTROSPECTION_QUERY:
        return False
    variables = document.get("variables")
    return variables is None or variables == {}

QUERY_ROOT_FIELDS = frozenset(
    {
        "viewer",
        "account",
        "organization",
        "order",
        "file",
        "search",
        "introspection",
    }
)
MUTATION_ROOT_FIELDS = frozenset({"updateProfile"})
KNOWN_ROOT_FIELDS = QUERY_ROOT_FIELDS | MUTATION_ROOT_FIELDS

_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]*\Z")
_PUNCTUATION = frozenset("{}()[]:!$@=|&")


class GraphQLDocumentError(ValueError):
    """Raised when GraphQL operation semantics cannot be established safely."""


class GraphQLOperationType(StrEnum):
    QUERY = "query"
    MUTATION = "mutation"
    SUBSCRIPTION = "subscription"


@dataclass(frozen=True)
class GraphQLOperationDescriptor:
    """Validated operation semantics bound to a canonical document digest."""

    operation_type: GraphQLOperationType
    root_field: str
    operation_name: str | None
    canonical_document: str
    document_sha256: str
    source: str

    @property
    def operation_class(self) -> OperationClass:
        if self.operation_type is GraphQLOperationType.QUERY:
            return OperationClass.READ_ONLY
        return OperationClass.STATE_CHANGING


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str


def _tokenize(document: str) -> list[_Token]:
    if not isinstance(document, str) or not document.strip():
        raise GraphQLDocumentError("GraphQL document is empty")
    tokens: list[_Token] = []
    index = 0
    length = len(document)
    while index < length:
        char = document[index]
        if char in " \t\r\n,\ufeff":
            index += 1
            continue
        if char == "#":
            newline = document.find("\n", index)
            index = length if newline < 0 else newline + 1
            continue
        if document.startswith('"""', index):
            end = document.find('"""', index + 3)
            if end < 0:
                raise GraphQLDocumentError("Unterminated GraphQL block string")
            tokens.append(_Token("STRING", document[index : end + 3]))
            index = end + 3
            continue
        if char == '"':
            cursor = index + 1
            escaped = False
            while cursor < length:
                current = document[cursor]
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == '"':
                    break
                cursor += 1
            if cursor >= length:
                raise GraphQLDocumentError("Unterminated GraphQL string")
            tokens.append(_Token("STRING", document[index : cursor + 1]))
            index = cursor + 1
            continue
        if document.startswith("...", index):
            tokens.append(_Token("SPREAD", "..."))
            index += 3
            continue
        if char.isalpha() or char == "_":
            cursor = index + 1
            while cursor < length and (
                document[cursor].isalnum() or document[cursor] == "_"
            ):
                cursor += 1
            tokens.append(_Token("NAME", document[index:cursor]))
            index = cursor
            continue
        if char.isdigit() or (
            char == "-" and index + 1 < length and document[index + 1].isdigit()
        ):
            cursor = index + 1
            while cursor < length and (
                document[cursor].isdigit()
                or document[cursor] in ".eE+-"
            ):
                cursor += 1
            tokens.append(_Token("NUMBER", document[index:cursor]))
            index = cursor
            continue
        if char in _PUNCTUATION:
            tokens.append(_Token("PUNCT", char))
            index += 1
            continue
        raise GraphQLDocumentError(
            f"Unsupported character in GraphQL document: {char!r}"
        )
    return tokens


class _Parser:
    def __init__(self, tokens: list[_Token]):
        self.tokens = tokens
        self.position = 0

    def _peek(self) -> _Token | None:
        if self.position >= len(self.tokens):
            return None
        return self.tokens[self.position]

    def _take(self) -> _Token:
        token = self._peek()
        if token is None:
            raise GraphQLDocumentError("Unexpected end of GraphQL document")
        self.position += 1
        return token

    def _expect(self, value: str) -> _Token:
        token = self._take()
        if token.value != value:
            raise GraphQLDocumentError(
                f"Expected {value!r} in GraphQL document, found {token.value!r}"
            )
        return token

    def _expect_name(self) -> str:
        token = self._take()
        if token.kind != "NAME":
            raise GraphQLDocumentError(
                f"Expected a GraphQL name, found {token.value!r}"
            )
        return token.value

    def _skip_balanced(self, opening: str, closing: str) -> None:
        self._expect(opening)
        depth = 1
        while depth:
            token = self._take()
            if token.value == opening:
                depth += 1
            elif token.value == closing:
                depth -= 1

    def _skip_directives(self) -> None:
        while self._peek() is not None and self._peek().value == "@":
            self._take()
            self._expect_name()
            if self._peek() is not None and self._peek().value == "(":
                self._skip_balanced("(", ")")

    def _skip_fragment_definition(self) -> None:
        self._expect("fragment")
        self._expect_name()
        self._expect("on")
        self._expect_name()
        self._skip_directives()
        if self._peek() is None or self._peek().value != "{":
            raise GraphQLDocumentError("GraphQL fragment lacks a selection set")
        self._skip_balanced("{", "}")

    def _parse_selection_set(self, *, collect_root: bool) -> list[str]:
        self._expect("{")
        roots: list[str] = []
        field_count = 0
        while True:
            token = self._peek()
            if token is None:
                raise GraphQLDocumentError("Unterminated GraphQL selection set")
            if token.value == "}":
                self._take()
                break
            if token.kind == "SPREAD":
                self._take()
                if self._peek() is not None and self._peek().value == "on":
                    self._take()
                    self._expect_name()
                    self._skip_directives()
                    self._parse_selection_set(collect_root=False)
                    if collect_root:
                        raise GraphQLDocumentError(
                            "Root inline fragments are not supported by the "
                            "deterministic mock GraphQL runtime"
                        )
                else:
                    # Fragment spreads can hide root fields; fail closed instead
                    # of executing a partially understood operation.
                    raise GraphQLDocumentError(
                        "GraphQL fragment spreads are not supported by the "
                        "deterministic mock GraphQL runtime"
                    )
                continue
            # Field with optional alias.
            name = self._expect_name()
            if self._peek() is not None and self._peek().value == ":":
                self._take()
                name = self._expect_name()
            if self._peek() is not None and self._peek().value == "(":
                self._skip_balanced("(", ")")
            self._skip_directives()
            if self._peek() is not None and self._peek().value == "{":
                self._parse_selection_set(collect_root=False)
            field_count += 1
            if collect_root:
                roots.append(name)
        if collect_root and field_count == 0:
            raise GraphQLDocumentError("GraphQL operation selects no root field")
        return roots

    def parse_document(self, operation_name: str | None) -> tuple[str, str | None, str]:
        definitions: list[tuple[str, str | None, list[str]]] = []
        while self._peek() is not None:
            token = self._peek()
            if token.value == "{":
                roots = self._parse_selection_set(collect_root=True)
                definitions.append(("query", None, roots))
                continue
            if token.kind == "NAME" and token.value == "fragment":
                self._skip_fragment_definition()
                continue
            if token.kind == "NAME" and token.value in {
                "query",
                "mutation",
                "subscription",
            }:
                operation_type = self._take().value
                name = None
                if self._peek() is not None and self._peek().kind == "NAME":
                    name = self._take().value
                if self._peek() is not None and self._peek().value == "(":
                    self._skip_balanced("(", ")")
                self._skip_directives()
                if self._peek() is None or self._peek().value != "{":
                    raise GraphQLDocumentError(
                        "GraphQL operation lacks a selection set"
                    )
                roots = self._parse_selection_set(collect_root=True)
                definitions.append((operation_type, name, roots))
                continue
            raise GraphQLDocumentError(
                f"Unsupported GraphQL definition near {token.value!r}"
            )
        if not definitions:
            raise GraphQLDocumentError("GraphQL document defines no operation")
        if len(definitions) > 1:
            if not operation_name:
                raise GraphQLDocumentError(
                    "Multiple GraphQL operations require an explicit operation name"
                )
            selected = [item for item in definitions if item[1] == operation_name]
            if len(selected) != 1:
                raise GraphQLDocumentError(
                    "GraphQL operation name does not identify exactly one operation"
                )
            operation_type, name, roots = selected[0]
        else:
            operation_type, name, roots = definitions[0]
            if operation_name is not None and name != operation_name:
                raise GraphQLDocumentError(
                    "Supplied GraphQL operation name does not match the document"
                )
        if len(roots) != 1:
            raise GraphQLDocumentError(
                "The deterministic mock GraphQL runtime requires exactly one "
                "root field per operation"
            )
        return operation_type, name, roots[0]


def _validate_schema(
    operation_type: str, root_field: str
) -> GraphQLOperationType:
    try:
        parsed_type = GraphQLOperationType(operation_type)
    except ValueError as exc:
        raise GraphQLDocumentError(
            f"Unsupported GraphQL operation type: {operation_type!r}"
        ) from exc
    if parsed_type is GraphQLOperationType.SUBSCRIPTION:
        raise GraphQLDocumentError(
            "GraphQL subscriptions are not supported by the mock runtime"
        )
    if not _NAME.match(root_field):
        raise GraphQLDocumentError("GraphQL root field is not a valid name")
    if parsed_type is GraphQLOperationType.MUTATION:
        if root_field not in MUTATION_ROOT_FIELDS:
            raise GraphQLDocumentError(
                f"{root_field!r} is not a Mutation root field in the synthetic schema"
            )
    else:
        if root_field not in QUERY_ROOT_FIELDS:
            raise GraphQLDocumentError(
                f"{root_field!r} is not a Query root field in the synthetic schema"
            )
    if root_field not in KNOWN_ROOT_FIELDS:
        raise GraphQLDocumentError("GraphQL root field is not in the synthetic schema")
    return parsed_type


def _is_introspection_descriptor(descriptor: GraphQLOperationDescriptor) -> bool:
    return (
        descriptor.source == "standard-introspection-body"
        and descriptor.operation_type is GraphQLOperationType.QUERY
        and descriptor.root_field == "__schema"
    )


def parse_graphql_document(
    document: str, *, operation_name: str | None = None
) -> GraphQLOperationDescriptor:
    """Parse and validate a GraphQL document without trusting side metadata."""
    tokens = _tokenize(document)
    operation_type, name, root_field = _Parser(tokens).parse_document(operation_name)
    parsed_type = _validate_schema(operation_type, root_field)
    canonical = f"{parsed_type.value} {{ {root_field} }}"
    digest = hashlib.sha256(
        f"{canonical}\0{name or ''}".encode("utf-8")
    ).hexdigest()
    return GraphQLOperationDescriptor(
        operation_type=parsed_type,
        root_field=root_field,
        operation_name=name,
        canonical_document=canonical,
        document_sha256=digest,
        source="document",
    )


def _headers(intent: OperationIntent) -> dict[str, str]:
    return {str(name).lower(): str(value) for name, value in intent.request_headers}


def resolve_graphql_intent(intent: OperationIntent) -> GraphQLOperationDescriptor:
    """Derive the authoritative operation for an intent.

    A canonical query document is preferred. Legacy operation/field headers are
    accepted only as a request encoding for fixtures; both must be present and
    the synthesized document is parsed and schema-validated exactly like a real
    document. If both encodings are present they must agree.
    """
    headers = _headers(intent)
    document = headers.get(QUERY_DOCUMENT_HEADER, "").strip()
    operation_name = headers.get(OPERATION_NAME_HEADER, "").strip() or None
    legacy_operation = headers.get(LEGACY_OPERATION_HEADER, "").strip()
    legacy_field = headers.get(LEGACY_FIELD_HEADER, "").strip()
    if document:
        descriptor = parse_graphql_document(
            document, operation_name=operation_name
        )
        if legacy_operation and legacy_operation.lower() != descriptor.operation_type.value:
            raise GraphQLDocumentError(
                "GraphQL operation header conflicts with the parsed document"
            )
        if legacy_field and legacy_field != descriptor.root_field:
            raise GraphQLDocumentError(
                "GraphQL field header conflicts with the parsed document"
            )
        return descriptor
    if legacy_operation or legacy_field:
        if not legacy_operation or not legacy_field:
            raise GraphQLDocumentError(
                "GraphQL operation and field metadata must be supplied together"
            )
        if operation_name is not None:
            raise GraphQLDocumentError(
                "An operation name requires an explicit GraphQL document"
            )
        synthesized = f"{legacy_operation} {{ {legacy_field} }}"
        descriptor = parse_graphql_document(synthesized)
        return GraphQLOperationDescriptor(
            operation_type=descriptor.operation_type,
            root_field=descriptor.root_field,
            operation_name=descriptor.operation_name,
            canonical_document=descriptor.canonical_document,
            document_sha256=descriptor.document_sha256,
            source="legacy-metadata",
        )
    raise GraphQLDocumentError(
        "GraphQL intent has no query document; operation semantics cannot be established"
    )


def validate_graphql_intent(intent: OperationIntent) -> GraphQLOperationDescriptor:
    """Validate protocol/class metadata against the parsed operation semantics."""
    standard_introspection = False
    try:
        descriptor = resolve_graphql_intent(intent)
    except GraphQLDocumentError:
        if (
            str(getattr(intent, "method", "")).upper() == "POST"
            and is_standard_introspection_request(
                getattr(intent, "request_body", b"") or b""
            )
        ):
            standard_introspection = True
            canonical = f"query {GRAPHQL_INTROSPECTION_OPERATION} {{ __schema }}"
            descriptor = GraphQLOperationDescriptor(
                operation_type=GraphQLOperationType.QUERY,
                root_field="__schema",
                operation_name=GRAPHQL_INTROSPECTION_OPERATION,
                canonical_document=canonical,
                document_sha256=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                source="standard-introspection-body",
            )
        else:
            raise
    protocol = (intent.protocol or "").strip()
    if protocol and protocol != GRAPHQL_PROTOCOL:
        raise GraphQLDocumentError(
            f"Unsupported GraphQL protocol marker: {protocol!r}"
        )
    if (
        intent.operation_class is OperationClass.READ_ONLY
        and descriptor.operation_type is not GraphQLOperationType.QUERY
    ):
        raise GraphQLDocumentError(
            "A GraphQL mutation cannot execute through the READ_ONLY path"
        )
    if (
        intent.operation_class is OperationClass.STATE_CHANGING
        and descriptor.operation_type is not GraphQLOperationType.MUTATION
    ):
        # A standard introspection query is a read-only GraphQL Query whose
        # HTTP transport is POST. It is accepted for validation only when the
        # exact standard introspection body is present; the live transport and
        # policy still require STATE_CHANGING researcher approval for the POST.
        if not (
            standard_introspection
            and descriptor.source == "standard-introspection-body"
        ):
            raise GraphQLDocumentError(
                "State-changing GraphQL intent must resolve to a Mutation operation"
            )
    return descriptor


def validate_graphql_claim_semantics(
    *,
    mechanism: str,
    operation_type: str,
    root_field: str,
    operation_class: str,
) -> GraphQLOperationDescriptor:
    """Validate a claim scope's declared GraphQL semantics.

    Claim scopes are persisted planning records and must agree with the same
    schema/operation rules used at execution time.
    """
    if mechanism not in {"object", "function", "property"}:
        raise GraphQLDocumentError("Unsupported GraphQL claim mechanism")
    descriptor = parse_graphql_document(
        f"{operation_type} {{ {root_field} }}"
    )
    expected_class = (
        OperationClass.READ_ONLY.value
        if descriptor.operation_type is GraphQLOperationType.QUERY
        else OperationClass.STATE_CHANGING.value
    )
    if str(operation_class).upper() != expected_class:
        raise GraphQLDocumentError(
            f"GraphQL {descriptor.operation_type.value} claim must be classified "
            f"as {expected_class}, not {operation_class}"
        )
    if mechanism == "property" and descriptor.operation_type is not GraphQLOperationType.MUTATION:
        raise GraphQLDocumentError(
            "GraphQL property claims must use a Mutation operation"
        )
    if mechanism in {"object", "function"} and descriptor.operation_type is not GraphQLOperationType.QUERY:
        raise GraphQLDocumentError(
            "GraphQL object/function claims must use a Query operation"
        )
    return descriptor


def authoritative_claim_operation(scope: dict | None) -> str | None:
    """Return READ_ONLY/STATE_CHANGING from a persisted claim scope, or None.

    This is the campaign/planning-side guard that prevents a plan label from
    overriding the operation semantics encoded in a structured claim scope.
    """
    if not isinstance(scope, dict):
        return None
    dimensions = scope.get("dimensions")
    if not isinstance(dimensions, dict):
        return None
    if str(dimensions.get("api_surface", "")).upper() != "GRAPHQL":
        operation = str(dimensions.get("operation", "READ_ONLY"))
        return operation if operation in {"READ_ONLY", "STATE_CHANGING"} else None
    mechanism = str(dimensions.get("graphql_mechanism", ""))
    try:
        descriptor = validate_graphql_claim_semantics(
            mechanism=mechanism,
            operation_type=str(dimensions.get("graphql_operation_type", "")),
            root_field=str(dimensions.get("graphql_root_field", "")),
            operation_class=str(dimensions.get("operation", "")),
        )
    except GraphQLDocumentError:
        return None
    return descriptor.operation_class.value


def graphql_document_for_scope(scope: dict | None) -> str | None:
    """Build the canonical document used to execute a validated claim scope."""
    if not isinstance(scope, dict):
        return None
    dimensions = scope.get("dimensions")
    if not isinstance(dimensions, dict):
        return None
    if str(dimensions.get("api_surface", "")).upper() != "GRAPHQL":
        return None
    try:
        descriptor = validate_graphql_claim_semantics(
            mechanism=str(dimensions.get("graphql_mechanism", "")),
            operation_type=str(dimensions.get("graphql_operation_type", "")),
            root_field=str(dimensions.get("graphql_root_field", "")),
            operation_class=str(dimensions.get("operation", "")),
        )
    except GraphQLDocumentError:
        return None
    return descriptor.canonical_document
