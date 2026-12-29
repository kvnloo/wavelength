import pytest

from wavelength.z0id_signals import RawTextRejectedError, import_derived_signals, summarize_relationship_evidence

RECORD = {
    "entity_key": "alice-dev", "source_ref": "export:001", "relation_type": "follow", "signal_count": 3,
    "observed_at": "2026-01-01T00:00:00Z", "consented": True, "metadata": {"platform": "github"},
}


def test_follow_is_interest_only_and_import_is_idempotent(conn):
    assert import_derived_signals(conn, [RECORD]) == 1
    assert import_derived_signals(conn, [RECORD]) == 1
    evidence = summarize_relationship_evidence(conn, "alice-dev")
    assert evidence["counts"] == {"follow": 3}
    assert evidence["user_interest"] is True
    assert evidence["reciprocity"] is evidence["known_person"] is False
    import_derived_signals(conn, [RECORD | {"relation_type": "prior_coauthor"}])
    evidence = summarize_relationship_evidence(conn, "alice-dev")
    assert evidence["known_person"] and not evidence["reciprocity"]


@pytest.mark.parametrize("key", [
    "body", "message_text", "raw_content", "dm_text", "transcript", "email_body", "prompt",
])
def test_rejects_raw_metadata_before_any_write(conn, key):
    bad = RECORD | {"metadata": {"nested": [{key: "arbitrary text"}]}}
    with pytest.raises(RawTextRejectedError):
        import_derived_signals(conn, [RECORD, bad])
    assert not summarize_relationship_evidence(conn, "alice-dev")["counts"]


@pytest.mark.parametrize("change", [
    {"consented": 1}, {"consented": False}, {"source_ref": ""}, {"observed_at": ""},
    {"signal_count": -1}, {"metadata": {"example": "unstructured prose"}}, {"unknown": "field"},
])
def test_rejects_invalid_derived_records(conn, change):
    with pytest.raises(ValueError):
        import_derived_signals(conn, [RECORD | change])


@pytest.mark.parametrize("change", [
    {"entity_key": "bob" + "@" + "example.com"},
    {"metadata": {"email": "value"}},
    {"metadata": {"phone": "+15551234567"}},
    {"metadata": {"message": "hi"}},
    {"metadata": {"k": "sk-" + "abcdef1234567890"}},
    {"source_ref": "sk-" + "abcdef1234567890"},
    {"metadata": {"k": "bob" + "@" + "example.com"}},
])
def test_private_values_rejected(conn, change):
    with pytest.raises(ValueError):
        import_derived_signals(conn, [RECORD | change])
