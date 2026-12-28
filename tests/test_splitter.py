from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest
from ruamel.yaml import YAML

from wazuh5_ops.splitter import (
    SplitError,
    convert_legacy_xml_to_v5,
    load_dead_rule_hits,
    map_legacy_rule_level,
    sanitize_v5_document,
    split_decoder_file,
    split_oversized_decoder,
)


def test_140kb_decoder_splits_in_order_after_sanitizing(tmp_path: Path) -> None:
    source = tmp_path / "large.yml"
    output = tmp_path / "output" / "decoders"
    name = "large_decoder"
    original_parents = ["base_decoder", "fallback_decoder"]
    header = {
        "name": name,
        "parents": original_parents,
        "parse": {"logpar": [{"event.original": "<message>"}]},
        "check": [{"event.original": "+exists()"}],
    }
    blocks = [
        {"map": [{"event.sequence": index}, {"message": f"{index:04d} café {'x' * 58}"}]}
        for index in range(1200)
    ]
    doc = {
        **header,
        "normalize": [
            {"map": [*block["map"], {"event.created": "+get_date($timestamp)"}]}
            if index % 20 == 0
            else block
            for index, block in enumerate(blocks)
        ],
    }
    yaml = YAML()
    yaml.allow_unicode = True
    with source.open("w", encoding="utf-8") as stream:
        yaml.dump(doc, stream)

    size = source.stat().st_size
    assert 130_000 <= size <= 150_000
    report = split_decoder_file(source, max_bytes=45000, out_dir=output)
    assert report.original_bytes == size
    assert report.total_blocks == 1200
    assert report.removed_get_date_count == 60
    assert len(report.chunks) >= 3
    assert {file.name for file in output.iterdir()} == {chunk.filename for chunk in report.chunks}

    expected_parents = original_parents
    recovered: list[object] = []
    for index, chunk in enumerate(report.chunks, start=1):
        body = (output / chunk.filename).read_bytes()
        assert body == chunk.yaml_text.encode("utf-8")
        assert len(body) == chunk.byte_size < 45000
        assert b"get_date(" not in body
        decoder = YAML(typ="safe").load(body)
        assert decoder["name"] == chunk.name == (name if index == 1 else f"{name}_part_{index}")
        assert decoder["parents"] == expected_parents
        assert chunk.parent == expected_parents[0]
        if index == 1:
            assert decoder["parse"] == header["parse"]
            assert decoder["check"] == header["check"]
        else:
            assert set(decoder) == {"name", "parents", "normalize"}
        assert chunk.normalize_count == len(decoder["normalize"])
        recovered.extend(decoder["normalize"])
        expected_parents = [chunk.name]

    assert recovered == blocks


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (-5, "informational"),
        (0, "informational"),
        (1, "low"),
        (3, "low"),
        (4, "medium"),
        (7, "medium"),
        (8, "high"),
        (11, "high"),
        (12, "critical"),
        (16, "critical"),
    ],
)
def test_legacy_rule_level_thresholds(level: int, expected: str) -> None:
    assert map_legacy_rule_level(level) == expected


def test_xml_decoder_fragment_conversion(tmp_path: Path) -> None:
    source = tmp_path / "decoders.xml"
    source.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<decoder name="custom" level="7">'
        "<parent>base</parent><prematch>custom: </prematch>"
        r'<regex type="pcre2">id=(\d+)</regex><order>event.id</order>'
        '</decoder><decoder name="next"><parent>base</parent></decoder>',
        encoding="utf-8",
    )
    converted, mapped, pruned = convert_legacy_xml_to_v5(source)
    assert converted["name"] == "custom"
    assert converted["parents"] == ["base"]
    assert (mapped, pruned) == (1, 0)
    report = split_decoder_file(source)
    assert report.mapped_legacy_levels == 1
    assert report.pruned_dead_rules == 0
    assert report.total_blocks == 2
    assert YAML(typ="safe").load(report.chunks[0].yaml_text) == converted
    blocks = YAML(typ="safe").load(report.chunks[0].yaml_text)["normalize"]
    assert blocks[0]["check"] == [{"event.original": {"pattern": "custom: "}}]
    assert blocks[0]["parse"]["regex"] == {
        "source": "event.original",
        "patterns": [{"pattern": r"id=(\d+)", "type": "pcre2"}],
        "order": ["event.id"],
    }
    assert blocks[0]["map"] == [{"decoder.name": "custom"}, {"rule.level": "medium"}]
    assert blocks[1]["map"] == [{"decoder.name": "next"}]


def test_xml_decoder_conversion_omits_parents_defined_in_the_same_file(tmp_path: Path) -> None:
    source = tmp_path / "sshd.xml"
    source.write_text(
        '<decoder name="sshd"><parent>external-base</parent></decoder>'
        '<decoder name="sshd-child"><parent>sshd</parent><parent>sshd-sibling</parent></decoder>'
        '<decoder name="sshd-sibling"><parent>external-base</parent></decoder>',
        encoding="utf-8",
    )

    converted, _, _ = convert_legacy_xml_to_v5(source)

    assert converted == {
        "name": "sshd",
        "parents": ["external-base"],
        "normalize": [
            {"map": [{"decoder.name": "sshd"}]},
            {"map": [{"decoder.name": "sshd-child"}]},
            {"map": [{"decoder.name": "sshd-sibling"}]},
        ],
    }


@pytest.mark.parametrize(
    ("filename", "contents"),
    [
        ("stats.csv", "rule_id,hits\n100001,0\n100002,5\n"),
        ("stats.csv", "id,count\n100001,0\n100002,5\n"),
        ("stats.json", '{"100001": 0, "100002": 5}'),
        (
            "stats.json",
            '[{"rule_id": "100001", "hits": 0}, {"rule_id": "100002", "hits": 5}]',
        ),
    ],
)
def test_rule_conversion_and_pruning(tmp_path: Path, filename: str, contents: str) -> None:
    stats = tmp_path / filename
    stats.write_text(contents, encoding="utf-8")
    assert load_dead_rule_hits(stats) == {"100001": 0, "100002": 5}
    source = tmp_path / "rules.xml"
    source.write_text(
        '<group name="local,syslog,">'
        '<rule id="100001" level="3"><description>dead</description></rule>'
        '<rule id="100002" level="12"><description>active</description>'
        '<field name="process.name">sshd</field></rule>'
        '<rule id="100003" level="0"><description>unknown</description></rule>'
        "</group>",
        encoding="utf-8",
    )
    assert convert_legacy_xml_to_v5(source)[1:] == (3, 0)
    converted, mapped, pruned = convert_legacy_xml_to_v5(
        source, dead_hits=load_dead_rule_hits(stats)
    )
    assert (mapped, pruned) == (2, 1)
    report = split_decoder_file(source, dead_stats_path=stats)
    assert (report.mapped_legacy_levels, report.pruned_dead_rules) == (2, 1)
    written = YAML(typ="safe").load(report.chunks[0].yaml_text)
    assert written == converted
    assert written["name"] == "rules"
    active, unknown = written["normalize"]
    assert {"rule.id": "100002"} in active["map"]
    assert {"rule.level": "critical"} in active["map"]
    assert {"rule.groups": ["local", "syslog"]} in active["map"]
    assert {"rule.id": "100003"} in unknown["map"]
    assert {"rule.level": "informational"} in unknown["map"]


def test_xml_rejects_external_entities(tmp_path: Path) -> None:
    fixture = tmp_path / "fixture.txt"
    fixture.write_text("test fixture", encoding="utf-8")
    source = tmp_path / "external.xml"
    source.write_text(
        f'<!DOCTYPE decoder [<!ENTITY fixture SYSTEM "{fixture.as_uri()}">]>'
        '<decoder name="custom"><prematch>&fixture;</prematch></decoder>',
        encoding="utf-8",
    )
    with pytest.raises(SplitError, match="DOCTYPE"):
        convert_legacy_xml_to_v5(source)


def test_sanitizer_removes_expressions_and_maps_only_rule_levels() -> None:
    doc: dict[str, object] = {
        "name": "local",
        "normalize": [
            {"map": [{"first": '+get_date($x, format(")"))'}, {"rule.level": 8}]},
            {"map": {"message": "keep+get_date() this", "another": "get_date()"}},
            {"map": [{"rule": {"level": "4"}}, {"level": 12}, {"rule.level": True}]},
            "+get_date($date)",
        ],
        "description": "get_date() is a legacy helper",
    }
    before = deepcopy(doc)
    cleaned, removed, mapped = sanitize_v5_document(doc)
    assert doc == before
    assert (removed, mapped) == (4, 2)
    assert cleaned == {
        "name": "local",
        "normalize": [
            {"map": [{"rule.level": "high"}]},
            {"map": {"message": "keep this"}},
            {"map": [{"rule": {"level": "medium"}}, {"level": 12}, {"rule.level": True}]},
        ],
        "description": "get_date() is a legacy helper",
    }
    assert sanitize_v5_document(cleaned) == (cleaned, 0, 0)


def test_split_handles_exact_limit_and_rejects_oversized_atomic_step() -> None:
    doc: dict[str, object] = {"name": "local", "normalize": [{"map": {"message": "é" * 300}}]}
    report = split_oversized_decoder(doc)
    limit = report.chunks[0].byte_size
    assert limit > 512
    assert split_oversized_decoder(doc, max_bytes=limit).chunks == report.chunks
    with pytest.raises(SplitError, match="Normalize block 1 cannot fit"):
        split_oversized_decoder(doc, max_bytes=limit - 1)
    for invalid in (511, 50000):
        with pytest.raises(SplitError, match="max_bytes"):
            split_oversized_decoder(doc, max_bytes=invalid)


@pytest.mark.parametrize("linked_path", ["directory", "ancestor", "file"])
def test_split_refuses_output_symlinks(tmp_path: Path, linked_path: str) -> None:
    source = tmp_path / "source.yaml"
    source.write_text("name: local\nnormalize: []\n", encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    existing = target / "existing.yml"
    existing.write_text("untouched", encoding="utf-8")
    out = tmp_path / "out"
    if linked_path == "directory":
        out.symlink_to(target, target_is_directory=True)
    elif linked_path == "ancestor":
        out.symlink_to(target, target_is_directory=True)
        out = out / "nested"
    else:
        out.mkdir()
        filename = split_decoder_file(source).chunks[0].filename
        (out / filename).symlink_to(existing)
    with pytest.raises(SplitError, match="symlink"):
        split_decoder_file(source, out_dir=out)
    assert list(target.iterdir()) == [existing]
    assert existing.read_text(encoding="utf-8") == "untouched"
