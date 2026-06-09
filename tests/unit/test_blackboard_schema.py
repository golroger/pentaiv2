from pentai.blackboard.schema import (
    BlackboardState,
    Finding,
    FormEntry,
    FormInput,
    ServiceEntry,
    TechnologyEntry,
    UrlEntry,
    merge_findings,
    url_signature,
)


# ---- url_signature ----

def test_url_signature_drops_fragment_and_param_values():
    a = url_signature("http://example.com/item?id=1#top")
    b = url_signature("http://example.com/item?id=2")
    assert a == b


def test_url_signature_sorts_param_names():
    a = url_signature("http://example.com/p?b=2&a=1")
    b = url_signature("http://example.com/p?a=9&b=8")
    assert a == b
    assert a[4] == ("a", "b")


def test_url_signature_normalizes_default_ports():
    assert url_signature("http://example.com/") == url_signature("http://example.com:80/")
    assert url_signature("https://example.com/") == url_signature("https://example.com:443/")
    assert url_signature("http://example.com/") != url_signature("http://example.com:8080/")


def test_url_signature_distinct_paths_stay_distinct():
    assert url_signature("http://x/users/1") != url_signature("http://x/users/2")


# ---- entry keys ----

def test_url_entry_key_collides_on_param_values():
    a = UrlEntry(url="http://x/item?id=1")
    b = UrlEntry(url="http://x/item?id=2")
    assert a.key() == b.key()


def test_form_entry_key_distinguishes_input_sets():
    a = FormEntry(action="http://x/login", method="post", inputs=[FormInput(name="user"), FormInput(name="pass")])
    b = FormEntry(action="http://x/login", method="POST", inputs=[FormInput(name="pass"), FormInput(name="user")])
    c = FormEntry(action="http://x/login", method="POST", inputs=[FormInput(name="token")])
    assert a.key() == b.key()  # method case + input order do not matter
    assert a.key() != c.key()


def test_technology_entry_key_case_insensitive_name():
    assert TechnologyEntry(name="Apache", version="2.4").key() == TechnologyEntry(name="apache", version="2.4").key()
    assert TechnologyEntry(name="apache", version="2.4").key() != TechnologyEntry(name="apache", version="2.2").key()


def test_service_entry_key():
    a = ServiceEntry(host="10.0.0.1", port=22)
    b = ServiceEntry(host="10.0.0.1", port=22, service="ssh")
    assert a.key() == b.key()
    assert a.key() != ServiceEntry(host="10.0.0.1", port=22, protocol="udp").key()


# ---- findings ----

def _finding(**overrides) -> Finding:
    base = dict(
        title="SQLi in id",
        vuln_class="sqli",
        affected_url="http://x/item?id=1",
        parameter="id",
    )
    base.update(overrides)
    return Finding(**base)


def test_finding_id_is_deterministic():
    a = _finding()
    b = _finding(affected_url="http://x/item?id=999")  # same endpoint signature
    assert a.fingerprint() == b.fingerprint()
    assert len(a.fingerprint()) == 12
    assert _finding(parameter="name").fingerprint() != a.fingerprint()


def test_merge_findings_is_sticky():
    old = _finding(confirmed=True, severity="high", discovered_at="2026-01-01T00:00:00+00:00")
    new = _finding(confirmed=False, severity="low", evidence="fresh evidence")
    merged = merge_findings(old, new)
    assert merged.confirmed is True  # never downgraded
    assert merged.severity == "high"  # max wins
    assert merged.discovered_at == "2026-01-01T00:00:00+00:00"  # earliest kept
    assert merged.evidence == "fresh evidence"  # observation fields refresh
    assert merged.updated_at >= new.updated_at


def test_merge_findings_can_strengthen():
    old = _finding(confirmed=False, severity="low")
    new = _finding(confirmed=True, severity="critical")
    merged = merge_findings(old, new)
    assert merged.confirmed is True
    assert merged.severity == "critical"


# ---- container persistence ----

def test_state_load_missing_returns_empty(tmp_path):
    state = BlackboardState.load(tmp_path / "absent.json")
    assert state.urls == [] and state.findings == []


def test_state_save_load_roundtrip(tmp_path):
    path = tmp_path / "blackboard.json"
    state = BlackboardState(session_id="s1", target="http://x")
    state.urls.append(UrlEntry(url="http://x/", discovered_by="recon"))
    state.findings.append(_finding())
    state.save(path)

    loaded = BlackboardState.load(path)
    assert loaded.session_id == "s1"
    assert loaded.urls[0].url == "http://x/"
    assert loaded.findings[0].vuln_class == "sqli"
    assert not path.with_suffix(".json.tmp").exists()
