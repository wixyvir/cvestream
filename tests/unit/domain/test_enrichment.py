"""Unit tests for the enrichment value types (story 6.3, story 6.5)."""

from cvestream.domain.enrichment import LlmTask, input_hash


def test_llm_task_has_group_summary() -> None:
    assert LlmTask.GROUP_SUMMARY == "group_summary"
    assert LlmTask.GROUP_SUMMARY.value == "group_summary"


def test_llm_task_members() -> None:
    assert {t.value for t in LlmTask} == {"classify", "summary", "group_summary"}


def test_input_hash_is_sha256_hex_of_utf8() -> None:
    assert input_hash("hello") == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )
    assert input_hash("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
