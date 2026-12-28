"""Migrate Wazuh decoders and split them to fit the engine's YAML size limit."""

from __future__ import annotations

import csv
import json
import os
import re
import stat
from collections.abc import Collection, Iterator
from contextlib import contextmanager, suppress
from dataclasses import replace
from io import StringIO
from pathlib import Path
from typing import cast
from urllib.parse import quote
from uuid import uuid4

from lxml import etree
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from .models import Severity5, SplitChunk, SplitReport

_INTEGER = re.compile(r"[+-]?[0-9]+\Z")
_GET_DATE = re.compile(r"(?:\+\s*|(?<![\w.]))get_date\s*\(")
_XML_DECLARATION = re.compile(rb"^(?:\xef\xbb\xbf)?(<\?xml\s+.*?\?>)", re.DOTALL)
_REMOVED = object()


class SplitError(ValueError):
    """A decoder, stats file, or output cannot be processed safely."""


def map_legacy_rule_level(level: int) -> Severity5:
    """Convert a Wazuh 4.x rule level to its Wazuh 5.0 severity."""
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 4:
        return "medium"
    if level >= 1:
        return "low"
    return "informational"


def _integer(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _INTEGER.fullmatch(value.strip()):
        return int(value)
    return None


def _hit_columns(fields: Collection[object]) -> tuple[str, str]:
    for id_column, hits_column in (("rule_id", "hits"), ("id", "count")):
        if id_column in fields and hits_column in fields:
            return id_column, hits_column
    raise SplitError("Expected rule_id,hits or id,count in alert stats")


def _json_hit_rows(data: object) -> Iterator[tuple[object, object]]:
    if isinstance(data, dict):
        yield from cast("dict[object, object]", data).items()
        return
    if not isinstance(data, list):
        raise SplitError("Expected an object or an array in JSON alert stats")
    for entry in cast("list[object]", data):
        if not isinstance(entry, dict):
            raise SplitError("Expected an object for each JSON alert stats row")
        row = cast("dict[object, object]", entry)
        id_column, hits_column = _hit_columns(row.keys())
        yield row[id_column], row[hits_column]


def _csv_hit_rows(data: str) -> Iterator[tuple[object, object]]:
    reader = csv.DictReader(StringIO(data, newline=""), strict=True)
    id_column, hits_column = _hit_columns(reader.fieldnames or [])
    for row in reader:
        yield row[id_column], row[hits_column]


def load_dead_rule_hits(stats_path: Path) -> dict[str, int]:
    """Load counts from a 90-day CSV or JSON alert export."""
    hits: dict[str, int] = {}
    try:
        data = stats_path.read_text(encoding="utf-8-sig")
        if stats_path.suffix.lower() == ".json" or data.lstrip().startswith(("{", "[")):
            rows = _json_hit_rows(json.loads(data))
        else:
            rows = _csv_hit_rows(data)
        for rule_id, count in rows:
            if isinstance(rule_id, bool) or not isinstance(rule_id, (str, int)):
                raise SplitError(f"Invalid rule ID {rule_id!r}")
            key = str(rule_id).strip()
            number = _integer(count)
            if not key or number is None or number < 0:
                raise SplitError(f"Invalid hit count for rule {rule_id!r}: {count!r}")
            hits[key] = hits.get(key, 0) + number
    except (OSError, ValueError, csv.Error) as exc:
        raise SplitError(f"Cannot load alert stats from {stats_path}: {exc}") from exc
    return hits


def _parse_legacy_xml(data: bytes) -> etree._Element:
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    try:
        try:
            root = etree.fromstring(data, parser)
        except etree.XMLSyntaxError:
            # Wazuh files can contain sibling decoders or groups without a common root.
            declaration = _XML_DECLARATION.match(data)
            prefix = declaration[1] if declaration else b""
            body = data[declaration.end():] if declaration else data.removeprefix(b"\xef\xbb\xbf")
            root = etree.fromstring(prefix + b"<migration>" + body + b"</migration>", parser)
    except etree.XMLSyntaxError as exc:
        raise SplitError(f"Invalid legacy XML: {exc}") from exc
    # lxml-stubs omits DocInfo.doctype.
    if root.getroottree().docinfo.doctype:  # type: ignore[union-attr]
        raise SplitError("DOCTYPE declarations are forbidden in legacy XML")
    return root


def _element_text(element: etree._Element) -> str:
    return "".join(cast("Iterator[str]", element.itertext()))


def _csv_values(value: str) -> list[str]:
    return [item for piece in value.split(",") if (item := piece.strip())]


def _legacy_patterns(
    element: etree._Element, tag: str
) -> Iterator[tuple[str, dict[str, str]]]:
    for child in element.findall(tag):
        yield _element_text(child), dict(cast("list[tuple[str, str]]", child.attrib.items()))


def _decoder_step(decoder: etree._Element) -> dict[str, object]:
    step: dict[str, object] = {}
    checks: list[dict[str, object]] = []
    for tag, field in (("program_name", "process.name"), ("prematch", "event.original")):
        for pattern, attributes in _legacy_patterns(decoder, tag):
            checks.append({field: {"pattern": pattern, **attributes}})
    if checks:
        step["check"] = checks

    order = _csv_values(decoder.findtext("order", ""))
    patterns = [
        {"pattern": pattern, **attributes}
        for pattern, attributes in _legacy_patterns(decoder, "regex")
    ]
    if patterns:
        step["parse"] = {
            "regex": {"source": "event.original", "patterns": patterns, "order": order}
        }

    fields: list[dict[str, object]] = [{"decoder.name": decoder.get("name")}]
    for tag in ("type", "plugin_decoder", "fts", "ftscomment", "accumulate"):
        child = decoder.find(tag)
        if child is not None:
            fields.append({f"decoder.{tag}": _element_text(child) or True})
    step["map"] = fields
    return step


def _rule_step(rule: etree._Element, rule_id: str) -> dict[str, object]:
    fields: list[dict[str, object]] = [{"rule.id": rule_id}]
    groups = [
        group_name
        for group in reversed(list(rule.iterancestors("group")))
        for group_name in _csv_values(group.get("name", ""))
    ]
    groups.extend(
        group_name
        for child in rule.findall("group")
        for group_name in _csv_values(_element_text(child))
    )
    if groups:
        fields.append({"rule.groups": list(dict.fromkeys(groups))})

    checks: list[dict[str, object]] = []
    for child in rule:
        tag = child.tag
        if not isinstance(tag, str) or tag == "group":
            continue
        if tag in {"description", "info", "mitre", "options"}:
            value = (
                [_element_text(technique).strip() for technique in child.findall("id")]
                if tag == "mitre"
                else _element_text(child)
            )
            fields.append({f"rule.{tag}": value})
        else:
            attributes = dict(cast("list[tuple[str, str]]", child.attrib.items()))
            checks.append({tag: {"value": _element_text(child), **attributes}})
    step: dict[str, object] = {"map": fields}
    if checks:
        step["check"] = checks
    return step


def _convert_legacy_xml(
    data: bytes, source_name: str, dead_hits: dict[str, int] | None
) -> tuple[dict[str, object], int, int]:
    root = _parse_legacy_xml(data)
    name = source_name
    parents: list[str] = []
    decoder_names: set[str] = set()
    blocks: list[dict[str, object]] = []
    mapped = pruned = 0
    has_content = False
    for element in root.iter("decoder", "rule"):
        has_content = True
        if element.tag == "decoder":
            decoder_name = element.get("name")
            if not decoder_name:
                raise SplitError("Legacy decoder is missing its name")
            if not decoder_names:
                name = decoder_name
            decoder_names.add(decoder_name)
            parents.extend(
                parent
                for child in element.findall("parent")
                if (parent := _element_text(child).strip())
            )
            step = _decoder_step(element)
        else:
            rule_id = element.get("id")
            if not rule_id:
                raise SplitError("Legacy rule is missing its ID")
            if dead_hits is not None and dead_hits.get(rule_id) == 0:
                pruned += 1
                continue
            step = _rule_step(element, rule_id)
        level = element.get("level")
        if level is not None:
            number = _integer(level)
            if number is None:
                raise SplitError(f"Invalid legacy level {level!r}")
            fields = cast("list[dict[str, object]]", step["map"])
            fields.append({"rule.level": map_legacy_rule_level(number)})
            mapped += 1
        blocks.append(step)
    if not has_content:
        raise SplitError("Legacy XML contains no decoder or rule elements")
    external_parents = [parent for parent in dict.fromkeys(parents) if parent not in decoder_names]
    return (
        {"name": name, "parents": external_parents, "normalize": blocks},
        mapped,
        pruned,
    )


def convert_legacy_xml_to_v5(
    xml_path: Path, *, dead_hits: dict[str, int] | None = None
) -> tuple[dict[str, object], int, int]:
    """Read legacy XML and return its decoder document and migration counts."""
    return _convert_legacy_xml(_read_source(xml_path), xml_path.stem, dead_hits)


def _strip_get_date(expression: str) -> tuple[object, int]:
    parts: list[str] = []
    end = count = 0
    while match := _GET_DATE.search(expression, end):
        depth = 1
        quoted = ""
        escaped = False
        for index in range(match.end(), len(expression)):
            char = expression[index]
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif quoted:
                if char == quoted:
                    quoted = ""
            elif char in ("'", '"'):
                quoted = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    break
        else:
            raise SplitError(f"Unclosed get_date call: {expression!r}")
        parts.append(expression[end:match.start()])
        count += 1 + sum(1 for _ in _GET_DATE.finditer(expression, match.end(), index))
        end = index + 1
    if count == 0:
        return expression, 0
    parts.append(expression[end:])
    result = "".join(parts).strip()
    return (result if result else _REMOVED), count


def sanitize_v5_document(doc: dict[str, object]) -> tuple[dict[str, object], int, int]:
    """Copy the document, removing legacy helpers and mapping numeric rule levels."""
    removed = mapped = 0

    def rewrite(value: object, *, expression: bool = False, rule: bool = False) -> object:
        nonlocal removed, mapped
        if isinstance(value, dict):
            cleaned: dict[object, object] = {}
            for key, entry in cast("dict[object, object]", value).items():
                if key == "rule.level" or (rule and key == "level"):
                    level = _integer(entry)
                    if level is not None:
                        cleaned[key] = map_legacy_rule_level(level)
                        mapped += 1
                        continue
                result = rewrite(
                    entry,
                    expression=expression or key in ("normalize", "map"),
                    rule=key == "rule",
                )
                if result is not _REMOVED:
                    cleaned[key] = result
            return _REMOVED if value and not cleaned and expression else cleaned
        if isinstance(value, list):
            cleaned_items = []
            for entry in cast("list[object]", value):
                result = rewrite(entry, expression=expression, rule=rule)
                if result is not _REMOVED:
                    cleaned_items.append(result)
            return _REMOVED if value and not cleaned_items and expression else cleaned_items
        if expression and isinstance(value, str):
            result, count = _strip_get_date(value)
            removed += count
            return result
        return value

    sanitized = cast("dict[str, object]", rewrite(doc))
    if "normalize" in doc and "normalize" not in sanitized:
        sanitized["normalize"] = []
    return sanitized, removed, mapped


def _dump_yaml(doc: dict[str, object]) -> str:
    yaml = YAML()
    yaml.allow_unicode = True
    yaml.default_flow_style = False
    yaml.indent(mapping=2, sequence=4, offset=2)
    buffer = StringIO()
    yaml.dump(doc, buffer)
    return buffer.getvalue()


def _byte_size(yaml_text: str) -> int:
    return len(yaml_text.encode("utf-8"))


def _chunk(name: str, parent: str | None, count: int, yaml_text: str) -> SplitChunk:
    filename = f"{quote(name, safe='')}.yml"
    return SplitChunk(name, filename, parent, count, _byte_size(yaml_text), yaml_text)


def _split_chunks(
    doc: dict[str, object], name: str, parent: str | None, blocks: list[object], limit: int
) -> tuple[SplitChunk, ...]:
    chunks: list[SplitChunk] = []
    start = 0
    while start < len(blocks):
        chunk_name = name if not chunks else f"{name}_part_{len(chunks) + 1}"
        header: dict[str, object] = (
            doc.copy() if not chunks else {"name": chunk_name, "parents": [parent]}
        )
        end = start + 1
        best: SplitChunk | None = None
        # Bound the search near a single chunk, even when many blocks remain.
        while True:
            header["normalize"] = blocks[start:end]
            candidate = _chunk(chunk_name, parent, end - start, _dump_yaml(header))
            if candidate.byte_size > limit:
                break
            best = candidate
            if end == len(blocks):
                break
            end = min(start + 2 * (end - start), len(blocks))
        if best is None:
            raise SplitError(
                f"Normalize block {start + 1} cannot fit in {limit} bytes for {chunk_name}"
            )
        # Block-style YAML adds bytes per step. Find the longest fitting prefix.
        low, high = start + best.normalize_count + 1, end - 1
        while low <= high:
            end = (low + high) // 2
            header["normalize"] = blocks[start:end]
            candidate = _chunk(chunk_name, parent, end - start, _dump_yaml(header))
            if candidate.byte_size <= limit:
                best = candidate
                low = end + 1
            else:
                high = end - 1
        chunks.append(best)
        start += best.normalize_count
        parent = chunk_name
    return tuple(chunks)


def split_oversized_decoder(
    doc: dict[str, object], *, max_bytes: int = 45000, source_name: str = "decoder"
) -> SplitReport:
    """Sanitize a decoder and split its ordered normalization steps into a chain."""
    if not 512 <= max_bytes < 50000:
        raise SplitError("max_bytes must be at least 512 and less than 50000")
    sanitized, removed, mapped = sanitize_v5_document(doc)
    name = sanitized.setdefault("name", source_name)
    if not isinstance(name, str) or not name.strip():
        raise SplitError("Decoder name must be a non-empty string")
    parents = sanitized.get("parents", [])
    if not isinstance(parents, list) or not all(isinstance(item, str) for item in parents):
        raise SplitError("Decoder parents must be a list of strings")
    parent = parents[0] if parents else None
    normalize = sanitized.get("normalize", [])
    if not isinstance(normalize, list):
        raise SplitError("Decoder normalize must be a list")
    blocks = cast("list[object]", normalize)
    first = _chunk(name, parent, len(blocks), _dump_yaml(sanitized))
    chunks: tuple[SplitChunk, ...]
    if first.byte_size <= max_bytes:
        chunks = (first,)
    elif blocks:
        chunks = _split_chunks(sanitized, name, parent, blocks, max_bytes)
    else:
        raise SplitError(f"Decoder header cannot fit in {max_bytes} bytes")
    return SplitReport(
        source_name=source_name,
        original_bytes=_byte_size(_dump_yaml(doc)),
        max_bytes=max_bytes,
        total_blocks=len(blocks),
        removed_get_date_count=removed,
        mapped_legacy_levels=mapped,
        pruned_dead_rules=0,
        chunks=chunks,
    )


def _read_source(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise SplitError(f"Cannot read {path}: {exc}") from exc


def _load_yaml(data: bytes) -> dict[str, object]:
    try:
        doc: object = YAML(typ="safe", pure=True).load(data)
    except (YAMLError, UnicodeError) as exc:
        raise SplitError(f"Invalid decoder YAML: {exc}") from exc
    if not isinstance(doc, dict) or not all(isinstance(key, str) for key in doc):
        raise SplitError("Decoder YAML must be a mapping with string keys")
    return cast("dict[str, object]", doc)


@contextmanager
def _output_directory(path: Path) -> Iterator[int]:
    path = path.absolute()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, flags)
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=directory)
            except FileNotFoundError:
                with suppress(FileExistsError):
                    os.mkdir(part, dir_fd=directory)
                child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        yield directory
    finally:
        os.close(directory)


def _check_destination(directory: int, filename: str) -> None:
    try:
        mode = os.stat(filename, dir_fd=directory, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise SplitError(f"Refusing symlink or other non-regular output file {filename}")


def _write_chunks(out_dir: Path, chunks: tuple[SplitChunk, ...]) -> None:
    try:
        with _output_directory(out_dir) as directory:
            for chunk in chunks:
                _check_destination(directory, chunk.filename)
            pending: dict[str, str] = {}
            try:
                for chunk in chunks:
                    temporary = f".{uuid4().hex}.tmp"
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                    fd = os.open(temporary, flags, 0o666, dir_fd=directory)
                    pending[temporary] = chunk.filename
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(chunk.yaml_text.encode("utf-8"))
                for temporary, filename in pending.items():
                    _check_destination(directory, filename)
                    os.replace(temporary, filename, src_dir_fd=directory, dst_dir_fd=directory)
            finally:
                for temporary in pending:
                    with suppress(FileNotFoundError):
                        os.unlink(temporary, dir_fd=directory)
    except OSError as exc:
        raise SplitError(f"Cannot write YAML to {out_dir} (symlinks are refused): {exc}") from exc


def split_decoder_file(
    input_path: Path,
    *,
    max_bytes: int = 45000,
    out_dir: Path | None = None,
    dead_stats_path: Path | None = None,
) -> SplitReport:
    """Migrate an XML or YAML file, using optional hit stats to prune legacy XML rules."""
    suffix = input_path.suffix.lower()
    if suffix not in {".xml", ".yaml", ".yml"}:
        raise SplitError(f"Unsupported decoder file type: {input_path.suffix!r}")
    data = _read_source(input_path)
    mapped = pruned = 0
    if suffix == ".xml":
        hits = load_dead_rule_hits(dead_stats_path) if dead_stats_path is not None else None
        doc, mapped, pruned = _convert_legacy_xml(data, input_path.stem, hits)
    else:
        doc = _load_yaml(data)
    report = split_oversized_decoder(doc, max_bytes=max_bytes, source_name=input_path.stem)
    report = replace(
        report,
        original_bytes=len(data),
        mapped_legacy_levels=report.mapped_legacy_levels + mapped,
        pruned_dead_rules=pruned,
    )
    if out_dir is not None:
        _write_chunks(out_dir, report.chunks)
    return report
