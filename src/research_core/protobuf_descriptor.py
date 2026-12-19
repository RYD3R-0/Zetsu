"""Dependency-free decoder for binary protobuf FileDescriptorSet artefacts.

Protobuf descriptors are commonly distributed as a compiled ``FileDescriptorSet``
(``.pb`` / ``.desc`` / ``.protoset``) rather than source ``.proto`` text. This
module decodes the bounded wire format into a normalized description and renders
an equivalent deterministic ``.proto`` source string, which is then handled by the
existing native protobuf analyzer and its Evidence/Feature/Lead/hypothesis
pipeline. No protoc or protobuf runtime is required.

Safety: bounded input size, bounded message/field/service counts, bounded
recursion, no execution, no external lookup, no network I/O. Only schema names,
types, labels, RPC facts and HTTP bindings are retained; option payloads and
unknown fields are skipped. The decoder refuses malformed/truncated wire data.
"""
from __future__ import annotations

from dataclasses import dataclass, field

MAX_DESCRIPTOR_BYTES = 2 * 1024 * 1024
MAX_FILES = 80
MAX_MESSAGES = 250
MAX_FIELDS = 2000
MAX_SERVICES = 60
MAX_METHODS = 300
MAX_DEPTH = 12

_WIRE_VARINT = 0
_WIRE_FIXED64 = 1
_WIRE_LEN = 2
_WIRE_FIXED32 = 5

_SCALAR_TYPES = {
    1: "double",
    2: "float",
    3: "int64",
    4: "uint64",
    5: "int32",
    6: "fixed64",
    7: "fixed32",
    8: "bool",
    9: "string",
    12: "bytes",
    13: "uint32",
    15: "sfixed32",
    16: "sfixed64",
    17: "sint32",
    18: "sint64",
}
_LABELS = {1: "optional", 2: "required", 3: "repeated"}
_HTTP_VERBS = {2: "GET", 3: "PUT", 4: "POST", 5: "DELETE", 6: "PATCH"}
_GOOGLE_HTTP_EXTENSION = 72295728


class DescriptorError(ValueError):
    """Raised when a binary FileDescriptorSet is malformed or too large."""


@dataclass
class _Field:
    name: str
    number: int
    label: str
    type: str
    type_name: str = ""
    oneof_index: int | None = None
    json_name: str = ""
    is_map_entry: bool = False


@dataclass
class _Message:
    name: str
    full_name: str
    fields: list[_Field] = field(default_factory=list)
    nested: list["_Message"] = field(default_factory=list)
    enums: list[str] = field(default_factory=list)
    oneofs: list[str] = field(default_factory=list)
    map_entry: bool = False


@dataclass
class _Method:
    name: str
    input_type: str
    output_type: str
    client_streaming: bool = False
    server_streaming: bool = False
    deprecated: bool = False
    http_bindings: list[dict[str, str]] = field(default_factory=list)


@dataclass
class _Service:
    name: str
    methods: list[_Method] = field(default_factory=list)


@dataclass
class _File:
    name: str
    package: str
    syntax: str
    dependencies: list[str] = field(default_factory=list)
    messages: list[_Message] = field(default_factory=list)
    enums: list[str] = field(default_factory=list)
    services: list[_Service] = field(default_factory=list)


def _clean_name(value: object, *, limit: int = 120) -> str:
    text = "".join(
        character
        for character in str(value or "").strip()
        if ord(character) >= 32 and ord(character) != 127
    )
    return text[:limit]


def _read_varint(data: bytes, offset: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for index in range(10):
        if offset >= end:
            raise DescriptorError("truncated protobuf varint")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
    raise DescriptorError("protobuf varint exceeds 10 bytes")


def _iter_fields(data: bytes, start: int, end: int):
    offset = start
    seen = 0
    while offset < end:
        seen += 1
        if seen > 200000:
            raise DescriptorError("protobuf message exceeds field limit")
        tag, offset = _read_varint(data, offset, end)
        field_number = tag >> 3
        wire_type = tag & 0x07
        if field_number <= 0:
            raise DescriptorError("invalid protobuf field number")
        if wire_type == _WIRE_VARINT:
            value, offset = _read_varint(data, offset, end)
            yield field_number, wire_type, value
        elif wire_type == _WIRE_FIXED64:
            if offset + 8 > end:
                raise DescriptorError("truncated fixed64 field")
            value = int.from_bytes(data[offset : offset + 8], "little")
            offset += 8
            yield field_number, wire_type, value
        elif wire_type == _WIRE_LEN:
            length, offset = _read_varint(data, offset, end)
            if length < 0 or offset + length > end:
                raise DescriptorError("length-delimited field exceeds message bounds")
            value = data[offset : offset + length]
            offset += length
            yield field_number, wire_type, value
        elif wire_type == _WIRE_FIXED32:
            if offset + 4 > end:
                raise DescriptorError("truncated fixed32 field")
            value = int.from_bytes(data[offset : offset + 4], "little")
            offset += 4
            yield field_number, wire_type, value
        else:
            raise DescriptorError(f"unsupported protobuf wire type {wire_type}")
    if offset != end:
        raise DescriptorError("protobuf field overran message bounds")


def _text(value: object, *, limit: int = 240) -> str:
    if isinstance(value, bytes):
        try:
            decoded = value.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return ""
        return _clean_name(decoded, limit=limit)
    return _clean_name(value, limit=limit)


def _varint_bool(value: object) -> bool:
    return bool(int(value) if isinstance(value, int) else 0)


def _parse_http_rule(data: bytes, *, depth: int = 0) -> list[dict[str, str]]:
    if depth > 4:
        return []
    try:
        fields = list(_iter_fields(data, 0, len(data)))
    except DescriptorError:
        return []
    bindings: list[dict[str, str]] = []
    path = ""
    method = ""
    additional: list[bytes] = []
    custom_path = ""
    for number, wire, value in fields:
        if wire != _WIRE_LEN:
            continue
        if number in _HTTP_VERBS:
            method = _HTTP_VERBS[number]
            path = _text(value, limit=1024)
        elif number == 8:  # response_body, ignore
            continue
        elif number == 11:
            additional.append(bytes(value))
        elif number == 12:
            # HttpCustom: kind=1 string, path=2 string
            try:
                for c_number, c_wire, c_value in _iter_fields(
                    bytes(value), 0, len(value)
                ):
                    if c_number == 2 and c_wire == _WIRE_LEN:
                        custom_path = _text(c_value, limit=1024)
            except DescriptorError:
                custom_path = ""
    if method and path:
        bindings.append({"method": method, "path": path})
    elif custom_path:
        bindings.append({"method": "POST", "path": custom_path})
    for nested in additional[:8]:
        bindings.extend(_parse_http_rule(nested, depth=depth + 1))
    return bindings[:8]


def _parse_method_options(data: bytes) -> tuple[bool, list[dict[str, str]]]:
    deprecated = False
    bindings: list[dict[str, str]] = []
    try:
        fields = list(_iter_fields(data, 0, len(data)))
    except DescriptorError:
        return False, []
    for number, wire, value in fields:
        if number == 33 and wire == _WIRE_VARINT:
            deprecated = _varint_bool(value)
        elif number == _GOOGLE_HTTP_EXTENSION and wire == _WIRE_LEN:
            bindings.extend(_parse_http_rule(bytes(value)))
    return deprecated, bindings[:8]


def _parse_field(data: bytes) -> _Field | None:
    values: dict[int, object] = {}
    for number, wire, value in _iter_fields(data, 0, len(data)):
        if number in {1, 2, 6, 10} and wire == _WIRE_LEN:
            values[number] = _text(value, limit=240)
        elif number in {3, 4, 5, 9, 17} and wire == _WIRE_VARINT:
            values[number] = value
    name = _clean_name(values.get(1), limit=80)
    if not name or not name.replace("_", "").isalnum() and not all(
        part.isidentifier() for part in name.split(".")
    ):
        # Protobuf identifiers are [A-Za-z_][A-Za-z0-9_]*; allow dotted type names.
        if not name or not all(
            part and (part[0].isalpha() or part[0] == "_") and part.replace("_", "").isalnum()
            for part in name.split(".")
        ):
            return None
    try:
        number = int(values.get(3, 0))
    except (TypeError, ValueError):
        number = 0
    if number <= 0 or number > 536870911:
        return None
    label_value = int(values.get(4, 1) or 1)
    label = _LABELS.get(label_value, "optional")
    type_enum = int(values.get(5, 0) or 0)
    type_name = _text(values.get(6), limit=240)
    if type_enum in _SCALAR_TYPES:
        field_type = _SCALAR_TYPES[type_enum]
    elif type_enum == 11:
        field_type = type_name
    elif type_enum == 14:
        field_type = type_name
    else:
        field_type = type_name or "Unknown"
    oneof_index = values.get(9)
    resolved_oneof = int(oneof_index) if isinstance(oneof_index, int) else None
    if label == "repeated" and type_name:
        # Kept for map-entry resolution by the caller; base type remains type_name.
        pass
    return _Field(
        name=name,
        number=number,
        label=label,
        type=field_type,
        type_name=type_name,
        oneof_index=resolved_oneof,
        json_name=_clean_name(values.get(10), limit=80),
    )


def _parse_message(data: bytes, *, parent: str, depth: int, counter: list[int]) -> _Message | None:
    if depth > MAX_DEPTH:
        raise DescriptorError("descriptor message nesting exceeds limit")
    values: dict[int, object] = {}
    field_blobs: list[bytes] = []
    message_blobs: list[bytes] = []
    enum_blobs: list[bytes] = []
    oneof_blobs: list[bytes] = []
    options_blob = b""
    for number, wire, value in _iter_fields(data, 0, len(data)):
        if number == 1 and wire == _WIRE_LEN:
            values[1] = _text(value, limit=80)
        elif number == 2 and wire == _WIRE_LEN:
            field_blobs.append(bytes(value))
        elif number == 3 and wire == _WIRE_LEN:
            message_blobs.append(bytes(value))
        elif number == 4 and wire == _WIRE_LEN:
            enum_blobs.append(bytes(value))
        elif number == 8 and wire == _WIRE_LEN:
            oneof_blobs.append(bytes(value))
        elif number == 7 and wire == _WIRE_LEN:
            options_blob = bytes(value)
    name = _clean_name(values.get(1), limit=80)
    if not name:
        return None
    full_name = f"{parent}.{name}" if parent else name
    map_entry = False
    if options_blob:
        try:
            for o_number, o_wire, o_value in _iter_fields(
                options_blob, 0, len(options_blob)
            ):
                if o_number == 7 and o_wire == _WIRE_VARINT:
                    map_entry = _varint_bool(o_value)
        except DescriptorError:
            map_entry = False
    message = _Message(
        name=name, full_name=full_name, map_entry=map_entry
    )
    for blob in oneof_blobs[:64]:
        for o_number, o_wire, o_value in _iter_fields(blob, 0, len(blob)):
            if o_number == 1 and o_wire == _WIRE_LEN:
                oneof_name = _clean_name(_text(o_value, limit=80), limit=80)
                if oneof_name:
                    message.oneofs.append(oneof_name)
    for blob in field_blobs[:MAX_FIELDS]:
        field_value = _parse_field(blob)
        if field_value is not None:
            message.fields.append(field_value)
        if len(message.fields) >= MAX_FIELDS:
            break
    for blob in message_blobs[:128]:
        counter[0] += 1
        if counter[0] > MAX_MESSAGES:
            raise DescriptorError("descriptor message count exceeds limit")
        nested = _parse_message(
            blob, parent=full_name, depth=depth + 1, counter=counter
        )
        if nested is not None:
            message.nested.append(nested)
    for blob in enum_blobs[:128]:
        enum_name = ""
        for e_number, e_wire, e_value in _iter_fields(blob, 0, len(blob)):
            if e_number == 1 and e_wire == _WIRE_LEN:
                enum_name = _clean_name(_text(e_value, limit=80), limit=80)
                break
        if enum_name:
            message.enums.append(enum_name)
    return message


def _parse_service(data: bytes) -> _Service | None:
    name = ""
    method_blobs: list[bytes] = []
    for number, wire, value in _iter_fields(data, 0, len(data)):
        if number == 1 and wire == _WIRE_LEN:
            name = _clean_name(_text(value, limit=80), limit=80)
        elif number == 2 and wire == _WIRE_LEN:
            method_blobs.append(bytes(value))
    if not name:
        return None
    service = _Service(name=name)
    for blob in method_blobs[:MAX_METHODS]:
        method_name = ""
        input_type = ""
        output_type = ""
        client_streaming = False
        server_streaming = False
        deprecated = False
        bindings: list[dict[str, str]] = []
        for number, wire, value in _iter_fields(blob, 0, len(blob)):
            if number == 1 and wire == _WIRE_LEN:
                method_name = _clean_name(_text(value, limit=100), limit=100)
            elif number == 2 and wire == _WIRE_LEN:
                input_type = _text(value, limit=240)
            elif number == 3 and wire == _WIRE_LEN:
                output_type = _text(value, limit=240)
            elif number == 4 and wire == _WIRE_LEN:
                deprecated, bindings = _parse_method_options(bytes(value))
            elif number == 5 and wire == _WIRE_VARINT:
                client_streaming = _varint_bool(value)
            elif number == 6 and wire == _WIRE_VARINT:
                server_streaming = _varint_bool(value)
        if method_name and input_type and output_type:
            service.methods.append(
                _Method(
                    name=method_name,
                    input_type=input_type,
                    output_type=output_type,
                    client_streaming=client_streaming,
                    server_streaming=server_streaming,
                    deprecated=deprecated,
                    http_bindings=bindings,
                )
            )
    return service


def _parse_file(data: bytes, *, counter: list[int]) -> _File | None:
    name = ""
    package = ""
    syntax = "proto2"
    dependencies: list[str] = []
    message_blobs: list[bytes] = []
    enum_blobs: list[bytes] = []
    service_blobs: list[bytes] = []
    for number, wire, value in _iter_fields(data, 0, len(data)):
        if number == 1 and wire == _WIRE_LEN:
            name = _text(value, limit=160)
        elif number == 2 and wire == _WIRE_LEN:
            package = _text(value, limit=160)
        elif number == 3 and wire == _WIRE_LEN:
            dependency = _text(value, limit=160)
            if dependency and len(dependencies) < 40:
                dependencies.append(dependency)
        elif number == 4 and wire == _WIRE_LEN:
            message_blobs.append(bytes(value))
        elif number == 5 and wire == _WIRE_LEN:
            enum_blobs.append(bytes(value))
        elif number == 6 and wire == _WIRE_LEN:
            service_blobs.append(bytes(value))
        elif number == 12 and wire == _WIRE_LEN:
            syntax = _text(value, limit=24) or "proto2"
    if not (name or package or message_blobs or service_blobs):
        return None
    file_model = _File(
        name=name,
        package=package,
        syntax=syntax if syntax in {"proto2", "proto3"} else "proto2",
        dependencies=dependencies,
    )
    for blob in message_blobs[:128]:
        counter[0] += 1
        if counter[0] > MAX_MESSAGES:
            raise DescriptorError("descriptor message count exceeds limit")
        message = _parse_message(blob, parent="", depth=0, counter=counter)
        if message is not None:
            file_model.messages.append(message)
    for blob in enum_blobs[:128]:
        enum_name = ""
        for e_number, e_wire, e_value in _iter_fields(blob, 0, len(blob)):
            if e_number == 1 and e_wire == _WIRE_LEN:
                enum_name = _clean_name(_text(e_value, limit=80), limit=80)
                break
        if enum_name:
            file_model.enums.append(enum_name)
    for blob in service_blobs[:MAX_SERVICES]:
        service = _parse_service(blob)
        if service is not None:
            file_model.services.append(service)
    return file_model


def parse_descriptor_set(data: bytes) -> list[_File]:
    if not isinstance(data, (bytes, bytearray)):
        raise DescriptorError("FileDescriptorSet must be binary bytes")
    raw = bytes(data)
    if not raw:
        raise DescriptorError("FileDescriptorSet is empty")
    if len(raw) > MAX_DESCRIPTOR_BYTES:
        raise DescriptorError("FileDescriptorSet exceeds analysis limit")
    files: list[_File] = []
    counter = [0]
    for number, wire, value in _iter_fields(raw, 0, len(raw)):
        if number == 1 and wire == _WIRE_LEN:
            if len(files) >= MAX_FILES:
                raise DescriptorError("FileDescriptorSet file count exceeds limit")
            parsed = _parse_file(bytes(value), counter=counter)
            if parsed is not None:
                files.append(parsed)
        # Unknown top-level fields are ignored by protobuf wire compatibility.
    if not files:
        raise DescriptorError("FileDescriptorSet contains no file descriptors")
    return files


def looks_like_descriptor_set(data: bytes) -> bool:
    try:
        files = parse_descriptor_set(data)
    except (DescriptorError, ValueError):
        return False
    return any(
        file.name or file.package or file.messages or file.services for file in files
    )


def _proto_identifier(value: str, fallback: str = "Unnamed") -> str:
    cleaned = "".join(
        character if (character.isalnum() or character in "._") else "_"
        for character in str(value or "")
    ).strip(".")
    if not cleaned:
        return fallback
    if cleaned[0].isdigit():
        cleaned = "_" + cleaned
    return cleaned[:160]


def _relative_type(type_name: str, package: str) -> str:
    cleaned = str(type_name or "").lstrip(".")
    if package and cleaned.startswith(package + "."):
        return cleaned[len(package) + 1 :]
    return cleaned


def _map_target(
    field: _Field,
    *,
    package: str,
    map_entries: dict[str, _Message],
) -> _Message | None:
    if field.label != "repeated" or not field.type_name:
        return None
    key = str(field.type_name).lstrip(".")
    entry = map_entries.get(key)
    if entry is None and package and not key.startswith(package + "."):
        entry = map_entries.get(f"{package}.{key}")
    return entry


def descriptor_set_to_proto_source(data: bytes) -> tuple[str, dict[str, object]]:
    """Convert a bounded binary FileDescriptorSet to equivalent `.proto` text."""
    files = parse_descriptor_set(data)
    package = next((item.package for item in files if item.package), "")
    syntax = next((item.syntax for item in files if item.syntax), "proto2")
    lines: list[str] = [f'syntax = "{syntax}";']
    if package:
        lines.append(f"package {_proto_identifier(package)};")
    for file in files:
        for dependency in file.dependencies[:20]:
            safe = _proto_identifier(dependency, "dependency.proto").replace("..", "_")
            lines.append(f'import "{safe}";')
    lines.append("")

    map_entries: dict[str, _Message] = {}

    def collect_maps(message: _Message, prefix: str) -> None:
        full = message.full_name
        qualified = f"{prefix}.{full}" if prefix else full
        map_entries[qualified] = message
        map_entries[full] = message
        for nested in message.nested:
            collect_maps(nested, prefix)

    for file in files:
        for message in file.messages:
            collect_maps(message, file.package)
            for nested in message.nested:
                collect_maps(nested, file.package)

    def scalar_type(field: _Field, *, owner: str) -> str:
        if field.type_name:
            return _relative_type(field.type_name, package)
        return field.type or "string"

    def emit_field(
        field: _Field,
        *,
        package: str,
        owner_full: str,
        indent: str,
        in_oneof: bool = False,
    ) -> list[str]:
        target = _map_target(
            field, package=package, map_entries=map_entries
        )
        if target is not None:
            key_field = next(
                (item for item in target.fields if item.number == 1), None
            )
            value_field = next(
                (item for item in target.fields if item.number == 2), None
            )
            key_type = scalar_type(key_field, owner=owner_full) if key_field else "string"
            value_type = (
                scalar_type(value_field, owner=owner_full) if value_field else "string"
            )
            return [
                f"{indent}map<{key_type}, {value_type}> "
                f"{_proto_identifier(field.name, 'field')} = {field.number};"
            ]
        type_name = _relative_type(field.type_name, package) if field.type_name else field.type
        type_name = _proto_identifier(type_name or "string", "string")
        label = "" if in_oneof or field.label == "optional" else f"{field.label} "
        if not in_oneof and field.label == "repeated":
            label = "repeated "
        return [
            f"{indent}{label}{type_name} {_proto_identifier(field.name, 'field')} = {field.number};"
        ]

    def emit_message(message: _Message, *, indent: str, file_package: str) -> None:
        name = _proto_identifier(message.name)
        lines.append(f"{indent}message {name} {{")
        inner = indent + "  "
        for nested in message.nested:
            if nested.map_entry:
                continue
            emit_message(nested, indent=inner, file_package=file_package)
        for enum_name in message.enums[:32]:
            lines.append(f"{inner}enum {_proto_identifier(enum_name)} {{ UNKNOWN = 0; }}")
        if message.map_entry:
            # A map entry message is not emitted; the containing field becomes map<K,V>.
            pass
        by_oneof: dict[int, list[_Field]] = {}
        plain: list[_Field] = []
        for field_value in message.fields:
            if (
                field_value.oneof_index is not None
                and 0 <= field_value.oneof_index < len(message.oneofs)
            ):
                by_oneof.setdefault(field_value.oneof_index, []).append(field_value)
            else:
                plain.append(field_value)
        for field_value in plain:
            lines.extend(
                emit_field(
                    field_value,
                    package=package,
                    owner_full=message.full_name,
                    indent=inner,
                )
            )
        for index in sorted(by_oneof):
            oneof_name = _proto_identifier(message.oneofs[index], f"oneof_{index}")
            lines.append(f"{inner}oneof {oneof_name} {{")
            for field_value in by_oneof[index]:
                lines.extend(
                    emit_field(
                        field_value,
                        package=package,
                        owner_full=message.full_name,
                        indent=inner + "  ",
                        in_oneof=True,
                    )
                )
            lines.append(f"{inner}}}")
        lines.append(f"{indent}}}")

    seen_messages: set[str] = set()
    seen_services: set[str] = set()

    def emit_file_items(file: _File) -> None:
        for message in file.messages:
            key = message.full_name
            if key in seen_messages:
                continue
            seen_messages.add(key)
            emit_message(message, indent="", file_package=file.package)
            lines.append("")
        for enum_name in file.enums[:64]:
            safe = _proto_identifier(enum_name)
            if safe in seen_messages:
                continue
            seen_messages.add(safe)
            lines.append(f"enum {safe} {{ UNKNOWN = 0; }}")
        for service in file.services:
            if len(seen_services) >= MAX_SERVICES:
                break
            service_name = _proto_identifier(service.name)
            if service_name in seen_services:
                continue
            seen_services.add(service_name)
            lines.append(f"service {service_name} {{")
            for method in service.methods[:MAX_METHODS]:
                input_type = _proto_identifier(
                    _relative_type(method.input_type, file.package or package),
                    "Request",
                )
                output_type = _proto_identifier(
                    _relative_type(method.output_type, file.package or package),
                    "Response",
                )
                in_stream = "stream " if method.client_streaming else ""
                out_stream = "stream " if method.server_streaming else ""
                lines.append(
                    f"  rpc {_proto_identifier(method.name, 'Call')}"
                    f"({in_stream}{input_type}) returns ({out_stream}{output_type}) {{"
                )
                for binding in method.http_bindings[:8]:
                    method_verb = str(binding.get("method") or "GET").lower()
                    if method_verb not in {"get", "post", "put", "patch", "delete"}:
                        method_verb = "post"
                    path = str(binding.get("path") or "/").replace('"', "")
                    lines.append(
                        f'    option (google.api.http) = {{ {method_verb}: "{path}" }};'
                    )
                if method.deprecated:
                    lines.append("    option deprecated = true;")
                lines.append("  }")
            lines.append("}")
            lines.append("")

    for file in files:
        emit_file_items(file)
    metadata = {
        "file_count": len(files),
        "package": package,
        "syntax": syntax,
        "message_count": sum(
            1
            for file in files
            for message in file.messages
        ),
        "service_count": sum(len(file.services) for file in files),
    }
    return "\n".join(lines).rstrip() + "\n", metadata


__all__ = [
    "DescriptorError",
    "MAX_DESCRIPTOR_BYTES",
    "descriptor_set_to_proto_source",
    "looks_like_descriptor_set",
    "parse_descriptor_set",
]
