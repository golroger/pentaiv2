from pentai.capability.manifest import CapabilityManifest, ManifestEntry


def test_upsert_is_idempotent_on_key():
    m = CapabilityManifest()
    m.upsert(ManifestEntry(kind="pip", name="wfuzz", note="first"))
    m.upsert(ManifestEntry(kind="pip", name="wfuzz", note="second"))
    assert len(m.entries) == 1
    assert m.entries[0].note == "second"


def test_has_and_partitions():
    m = CapabilityManifest()
    m.upsert(ManifestEntry(kind="apt", name="gobuster", approved=True))
    m.upsert(ManifestEntry(kind="pip", name="wfuzz", approved=False))
    assert m.has("apt", "gobuster")
    assert not m.has("apt", "nonexistent")
    assert [e.name for e in m.approved_entries()] == ["gobuster"]
    assert [e.name for e in m.pending_entries()] == ["wfuzz"]


def test_remove():
    m = CapabilityManifest()
    m.upsert(ManifestEntry(kind="apt", name="gobuster"))
    assert m.remove("apt", "gobuster")
    assert not m.remove("apt", "gobuster")


def test_save_load_roundtrip(tmp_path):
    path = tmp_path / "manifest.json"
    m = CapabilityManifest()
    m.upsert(ManifestEntry(kind="pip", name="wfuzz", approved=True, source_target="dvwa"))
    m.save(path)

    loaded = CapabilityManifest.load(path)
    assert loaded.has("pip", "wfuzz")
    assert loaded.entries[0].source_target == "dvwa"
    assert loaded.entries[0].approved is True


def test_load_missing_returns_empty(tmp_path):
    loaded = CapabilityManifest.load(tmp_path / "absent.json")
    assert loaded.entries == []
