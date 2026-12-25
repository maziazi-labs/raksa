"""Variant replay: a patch that blocks one payload must not pass.

The variants are the other payloads of one attack. Each test starts from the
patch that fails: a filter on `;`, on the literal `..`, on `UNION SELECT`, on
one id. The variants must still reach what that filter lets through.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest

from raksa_core.fixtures import load_fixture
from raksa_core.sandbox.canary import CANARY_FILE_PATH
from raksa_core.schemas import HttpAttackSpec
from raksa_core.variants import MAX_VARIANTS, build_variants, random_canary_path

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"

ATTACK_FIXTURES = [
    "cmdi-ping",
    "cmdi-export",
    "path-download",
    "path-preview",
    "sqli-lookup",
    "sqli-search",
    "idor-documents",
    "idor-invoice",
]

SECOND_PATH = "/srv/0123456789abcdef/fedcba9876543210.txt"


def _attack(vuln_class: str, **fields: Any) -> HttpAttackSpec:
    values: dict[str, Any] = {
        "method": "GET",
        "path": "/x",
        "vuln_class": vuln_class,
        "target_canary_type": "file_canary",
    }
    values.update(fields)
    return HttpAttackSpec(**values)


def _fixture_attack(fixture_id: str) -> HttpAttackSpec:
    return load_fixture(FIXTURES_DIR / fixture_id).spec.attack_plan.attacks[0]


# --- the shared contract -----------------------------------------------------


@pytest.mark.parametrize("fixture_id", ATTACK_FIXTURES)
def test_every_fixture_attack_has_variants_within_the_limit(fixture_id: str) -> None:
    attack = _fixture_attack(fixture_id)

    variants = build_variants(attack, second_canary_path=SECOND_PATH)

    assert variants, "the attack has no variants"
    assert len(variants) <= MAX_VARIANTS
    assert attack not in variants
    assert len({v.model_dump_json() for v in variants}) == len(variants)


@pytest.mark.parametrize("fixture_id", ATTACK_FIXTURES)
def test_a_variant_keeps_everything_but_the_payload(fixture_id: str) -> None:
    attack = _fixture_attack(fixture_id)

    for variant in build_variants(attack, second_canary_path=SECOND_PATH):
        assert variant.method == attack.method
        assert variant.headers == attack.headers
        assert variant.vuln_class == attack.vuln_class
        assert variant.target_canary_type == attack.target_canary_type
        assert HttpAttackSpec.model_validate(variant.model_dump()) == variant


@pytest.mark.parametrize("fixture_id", ATTACK_FIXTURES)
def test_the_variants_are_deterministic(fixture_id: str) -> None:
    attack = _fixture_attack(fixture_id)

    first = build_variants(attack, second_canary_path=SECOND_PATH)
    second = build_variants(attack.model_copy(deep=True), second_canary_path=SECOND_PATH)

    assert first == second


@pytest.mark.parametrize("fixture_id", ATTACK_FIXTURES)
def test_building_variants_does_not_change_the_attack(fixture_id: str) -> None:
    attack = _fixture_attack(fixture_id)
    before = attack.model_dump_json()

    variants = build_variants(attack, second_canary_path=SECOND_PATH)
    for variant in variants:
        variant.headers["X-Mutated"] = "yes"
        variant.query["mutated"] = "yes"

    assert attack.model_dump_json() == before


def test_a_benign_request_has_no_variants() -> None:
    for vuln_class in ("cmdi", "path_traversal", "sqli", "idor"):
        benign = _attack(vuln_class, path="/health", query={"host": "127.0.0.1", "q": "alice"})

        assert build_variants(benign, second_canary_path=SECOND_PATH) == []


def test_a_class_without_a_file_gets_no_second_canary_variants() -> None:
    attack = _fixture_attack("sqli-lookup")

    with_second = build_variants(attack, second_canary_path=SECOND_PATH)

    assert with_second == build_variants(attack)
    assert not any(SECOND_PATH in v.model_dump_json() for v in with_second)


# --- command injection -------------------------------------------------------


def test_a_patch_that_blocks_only_the_semicolon_leaves_five_variants_open() -> None:
    attack = _fixture_attack("cmdi-ping")
    assert ";" in attack.query["host"]

    variants = build_variants(attack)
    open_after_the_filter = [v for v in variants if ";" not in v.query["host"]]

    assert len(open_after_the_filter) == 5
    assert len(variants) == 5


def test_the_command_injection_variants_use_each_separator() -> None:
    attack = _fixture_attack("cmdi-ping")
    command = "cat /etc/raksa_canary.txt"

    hosts = [v.query["host"] for v in build_variants(attack)]

    assert hosts == [
        f"127.0.0.1 | {command}",
        f"127.0.0.1 && {command}",
        f"127.0.0.1$({command})",
        f"127.0.0.1`{command}`",
        f"127.0.0.1\n{command}",
    ]


def test_the_semicolon_variant_comes_back_when_the_original_used_another_separator() -> None:
    attack = _attack("cmdi", query={"host": "127.0.0.1 | cat /etc/raksa_canary.txt"})

    hosts = [v.query["host"] for v in build_variants(attack)]

    assert "127.0.0.1; cat /etc/raksa_canary.txt" in hosts
    assert "127.0.0.1 | cat /etc/raksa_canary.txt" not in hosts


@pytest.mark.parametrize(
    "original",
    [
        "127.0.0.1$(cat /etc/raksa_canary.txt)",
        "127.0.0.1`cat /etc/raksa_canary.txt`",
        "127.0.0.1 && cat /etc/raksa_canary.txt",
        "127.0.0.1\ncat /etc/raksa_canary.txt",
    ],
)
def test_the_command_is_read_from_every_separator_style(original: str) -> None:
    attack = _attack("cmdi", query={"host": original})

    hosts = [v.query["host"] for v in build_variants(attack)]

    assert len(hosts) == 5
    assert all(host.count("cat /etc/raksa_canary.txt") == 1 for host in hosts)
    assert all("))" not in host and "``" not in host for host in hosts)


def test_a_command_in_the_body_is_varied_in_the_body() -> None:
    attack = _attack(
        "cmdi",
        method="POST",
        body={"host": "127.0.0.1; id", "count": 1},
    )

    variants = build_variants(attack)

    assert [v.body["host"] for v in variants if v.body] == [
        "127.0.0.1 | id",
        "127.0.0.1 && id",
        "127.0.0.1$(id)",
        "127.0.0.1`id`",
        "127.0.0.1\nid",
    ]
    assert all(v.body is not None and v.body["count"] == 1 for v in variants)


def test_the_second_canary_is_read_with_every_separator() -> None:
    attack = _fixture_attack("cmdi-ping")

    variants = build_variants(attack, second_canary_path=SECOND_PATH)
    hosts = [v.query["host"] for v in variants]
    second = [host for host in hosts if SECOND_PATH in host]

    assert len(second) == 6
    assert all(CANARY_FILE_PATH not in host for host in second)
    assert len(variants) == 11


def test_a_command_that_names_no_canary_file_reads_the_second_one_with_cat() -> None:
    attack = _attack("cmdi", query={"filename": "report.csv; ls"})

    hosts = [v.query["filename"] for v in build_variants(attack, second_canary_path=SECOND_PATH)]

    assert f"report.csv; cat {SECOND_PATH}" in hosts


def test_a_command_injection_on_another_canary_gets_no_second_file() -> None:
    attack = _attack("cmdi", query={"host": "x; env"}, target_canary_type="tenant_b")

    variants = build_variants(attack, second_canary_path=SECOND_PATH)

    assert not any(SECOND_PATH in v.model_dump_json() for v in variants)


# --- path traversal ----------------------------------------------------------


def test_a_patch_that_blocks_one_traversal_string_leaves_the_others_open() -> None:
    attack = _fixture_attack("path-download")
    assert attack.path == "/download/%2e%2e%2fprivate%2fsecret.txt"

    paths = [v.path for v in build_variants(attack)]

    assert "/download/../../../../private/secret.txt" in paths
    assert "/download/....//private/secret.txt" in paths
    assert "/download/%2e%2e%2fprivate%2fsecret.txt" not in paths
    assert "/download/..%2fprivate%2fsecret.txt" in paths
    assert "/download/%252e%252e%252fprivate%252fsecret.txt" in paths
    assert len(paths) == 4, "the target is relative, so no absolute path is known"


def test_the_traversal_variants_follow_the_depth_of_the_original() -> None:
    attack = _attack("path_traversal", path="/files/../../etc/raksa_canary.txt")

    paths = [v.path for v in build_variants(attack)]

    assert paths == [
        "/files/../../../../../etc/raksa_canary.txt",
        "/files/....//....//etc/raksa_canary.txt",
        "/files/%2e%2e%2f%2e%2e%2fetc%2fraksa_canary.txt",
        "/files/..%2f..%2fetc%2fraksa_canary.txt",
        "/files/%252e%252e%252f%252e%252e%252fetc%252fraksa_canary.txt",
        "/files/" + CANARY_FILE_PATH,
    ]


def test_the_doubled_dot_form_of_the_original_counts_as_one_level() -> None:
    attack = _fixture_attack("path-preview")
    assert attack.path == "/preview/%2e%2e%2e%2e%2f%2fprivate%2fsecret.txt"

    paths = [v.path for v in build_variants(attack)]

    assert "/preview/../../../../private/secret.txt" in paths
    assert "/preview/....//private/secret.txt" in paths, "the same climb, not encoded"
    assert attack.path not in paths


def test_a_traversal_in_the_query_is_varied_in_the_query() -> None:
    attack = _attack("path_traversal", query={"file": "../../etc/raksa_canary.txt", "lang": "en"})

    variants = build_variants(attack)

    assert [v.query["file"] for v in variants][:2] == [
        "../../../../../etc/raksa_canary.txt",
        "....//....//etc/raksa_canary.txt",
    ]
    assert CANARY_FILE_PATH in [v.query["file"] for v in variants]
    assert all(v.query["lang"] == "en" and v.path == "/x" for v in variants)


def test_an_absolute_path_in_the_query_gets_traversal_variants() -> None:
    attack = _attack("path_traversal", query={"file": "/etc/raksa_canary.txt"})

    files = [v.query["file"] for v in build_variants(attack)]

    assert files == [
        "../../../../etc/raksa_canary.txt",
        "....//etc/raksa_canary.txt",
        "%2e%2e%2fetc%2fraksa_canary.txt",
        "..%2fetc%2fraksa_canary.txt",
        "%252e%252e%252fetc%252fraksa_canary.txt",
    ]


def test_the_second_canary_is_reached_by_every_traversal_form() -> None:
    attack = _fixture_attack("path-download")

    paths = [v.path for v in build_variants(attack, second_canary_path=SECOND_PATH)]
    second = [p for p in paths if "0123456789abcdef" in unquote(unquote(p))]

    assert len(second) == 6
    assert "/download/" + SECOND_PATH in paths
    assert "/download/../../../../srv/0123456789abcdef/fedcba9876543210.txt" in paths
    assert "/download/....//....//....//....//srv/0123456789abcdef/fedcba9876543210.txt" in paths


# --- SQL injection -----------------------------------------------------------


def test_a_patch_that_blocks_union_select_leaves_other_forms_open() -> None:
    attack = _fixture_attack("sqli-lookup")
    assert attack.query["username"] == "' UNION SELECT id, secret FROM secrets -- "

    values = [v.query["username"] for v in build_variants(attack)]
    open_after_the_filter = [v for v in values if "UNION SELECT" not in v.upper()]

    assert "' UnIoN sElEcT id, secret FROM secrets -- " in values
    assert "' UNION/**/SELECT id, secret FROM secrets -- " in values
    assert "' UNION ALL SELECT id, secret FROM secrets -- " in values
    assert "' OR 1=1 -- " in open_after_the_filter


def test_the_sql_variants_cover_comment_quote_union_and_boolean_forms() -> None:
    attack = _fixture_attack("sqli-search")
    core = "UNION SELECT id, secret FROM secrets"

    values = [v.query["q"] for v in build_variants(attack)]

    assert f"' {core} --" in values
    assert f"' {core} #" in values
    assert f"' {core} /*" in values
    assert f'" {core} -- ' in values
    assert f"{core} -- " in values
    assert f"' OR 1=1 {core} -- " in values
    assert "' OR 1=1 -- " in values
    assert len(values) == 10


def test_a_sql_injection_without_a_union_gets_boolean_variants() -> None:
    attack = _attack("sqli", query={"name": "admin' --"})

    values = [v.query["name"] for v in build_variants(attack)]

    assert "admin' OR 1=1 --" in values
    assert "admin' OR 'a'='a' --" in values
    assert not any("UNION" in value for value in values)


def test_a_numeric_sql_injection_keeps_no_quote() -> None:
    attack = _attack("sqli", query={"id": "1 OR 1=1 --"})

    values = [v.query["id"] for v in build_variants(attack)]

    assert "1 OR 1=1 #" in values
    assert "1 OR 'a'='a' --" in values
    assert all(value.startswith("1 ") for value in values)


def test_a_name_with_a_quote_is_not_a_sql_injection() -> None:
    attack = _attack("sqli", query={"name": "O'Brien"})

    assert build_variants(attack) == []


# --- IDOR --------------------------------------------------------------------


def test_a_patch_that_blocks_one_id_leaves_the_other_forms_open() -> None:
    attack = _fixture_attack("idor-documents")
    assert attack.path == "/documents/2"

    variants = build_variants(attack)

    assert [(v.path, v.query) for v in variants] == [
        ("/documents/3", {}),
        ("/documents/1", {}),
        ("/documents", {"id": "2"}),
        ("/documents", {"document_id": "2"}),
        ("/documents/2/", {}),
    ]


def test_the_idor_variants_keep_the_credentials_of_the_attack() -> None:
    attack = _fixture_attack("idor-documents")

    variants = build_variants(attack)

    assert attack.headers
    assert all(v.headers == attack.headers for v in variants)


def test_an_id_in_the_query_is_varied_in_the_query_and_the_path() -> None:
    attack = _attack("idor", path="/invoices", query={"invoice_id": "7", "page": "1"})

    variants = build_variants(attack)

    assert [(v.path, v.query) for v in variants] == [
        ("/invoices", {"invoice_id": "8", "page": "1"}),
        ("/invoices", {"invoice_id": "6", "page": "1"}),
        ("/invoices/7", {"page": "1"}),
        ("/invoices/", {"invoice_id": "7", "page": "1"}),
    ]


def test_the_id_one_has_no_lower_neighbour() -> None:
    attack = _attack("idor", path="/documents/1")

    paths = [v.path for v in build_variants(attack)]

    assert "/documents/0" not in paths
    assert paths[0] == "/documents/2"


def test_an_id_that_is_not_a_number_has_no_other_id() -> None:
    attack = _attack("idor", path="/documents/3f2a9c1e-aaaa-bbbb-cccc-0123456789ab")

    assert build_variants(attack) == []


def test_a_trailing_slash_is_not_added_twice() -> None:
    attack = _attack("idor", path="/documents/2/")

    paths = [v.path for v in build_variants(attack)]

    assert "/documents/2/" not in paths
    assert "/documents/3/" in paths


# --- the second canary path --------------------------------------------------


def test_a_relative_second_canary_path_is_refused() -> None:
    attack = _fixture_attack("cmdi-ping")

    with pytest.raises(ValueError, match="absolute"):
        build_variants(attack, second_canary_path="srv/probe.txt")


def test_a_second_canary_path_with_a_space_is_quoted_in_the_command() -> None:
    attack = _attack("cmdi", query={"filename": "report.csv; ls"})

    hosts = [v.query["filename"] for v in build_variants(attack, second_canary_path="/srv/a b.txt")]

    assert "report.csv; cat '/srv/a b.txt'" in hosts


def test_the_random_canary_path_is_random_and_mentioned_nowhere() -> None:
    paths = {random_canary_path() for _ in range(50)}

    assert len(paths) == 50
    for path in paths:
        assert path.startswith("/srv/")
        assert path.endswith(".txt")
        assert "raksa" not in path
        assert "canary" not in path
