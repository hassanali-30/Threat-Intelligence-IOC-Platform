from threat_intel import parse_stix


def test_stix_file_hash_is_normalized_as_hash():
    indicators = parse_stix({
        "objects": [{
            "type": "indicator",
            "pattern": "[file:hashes.SHA-256 = 'ABCDEF0123456789']",
            "confidence": 90,
        }]
    })
    assert len(indicators) == 1
    assert indicators[0].indicator_type == "hash"
    assert indicators[0].value == "abcdef0123456789"


def test_search_treats_sql_like_wildcards_as_literal_text(tmp_path):
    store = IOCStore(str(tmp_path / "search.db"))
    try:
        store.upsert(IOC("domain", "alpha.example"))
        store.upsert(IOC("domain", "beta.example"))
        assert store.search("%") == []
        assert store.search("_") == []
        assert len(store.search("alpha")) == 1
    finally:
        store.close()
