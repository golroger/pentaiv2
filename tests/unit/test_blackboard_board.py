import json
import threading

from pentai.blackboard import Blackboard, Finding, ServiceEntry, UrlEntry
from pentai.scope.audit import AuditLog


def _board(tmp_path, **kwargs) -> Blackboard:
    return Blackboard(tmp_path, session_id="s1", target="http://x", **kwargs)


def _finding(**overrides) -> Finding:
    base = dict(
        title="SQLi in id",
        vuln_class="sqli",
        affected_url="http://x/item?id=1",
        parameter="id",
        agent="injection",
    )
    base.update(overrides)
    return Finding(**base)


# ---- post / dedup ----

def test_post_returns_true_then_false_on_duplicate(tmp_path):
    board = _board(tmp_path)
    assert board.post(UrlEntry(url="http://x/item?id=1")) is True
    assert board.post(UrlEntry(url="http://x/item?id=2")) is False  # same endpoint signature
    assert len(board.state.urls) == 1


def test_repost_does_not_reset_lifecycle(tmp_path):
    board = _board(tmp_path)
    entry = UrlEntry(url="http://x/a", discovered_by="recon")
    board.post(entry)
    claimed = board.claim("urls", entry.key(), "injection")
    assert claimed is not None

    board.post(UrlEntry(url="http://x/a", discovered_by="recon", status_code=200))
    again = board.state.urls[0]
    assert again.status == "claimed"  # re-crawl must not un-claim work
    assert again.claimed_by == "injection"
    assert again.discovered_by == "recon"
    assert again.status_code == 200  # observation fields refresh


# ---- claim lifecycle ----

def test_pending_claim_complete_release(tmp_path):
    board = _board(tmp_path)
    entry = ServiceEntry(host="10.0.0.1", port=22)
    board.post(entry)
    assert [e.key() for e in board.pending("services")] == [entry.key()]

    claimed = board.claim("services", entry.key(), "network")
    assert claimed.claimed_by == "network"
    assert board.pending("services") == []
    assert board.claim("services", entry.key(), "other") is None  # already claimed

    assert board.release("services", entry.key())
    assert board.claim("services", entry.key(), "network") is not None
    assert board.complete("services", entry.key())
    assert board.state.services[0].status == "tested"


def test_claim_missing_key_returns_none(tmp_path):
    board = _board(tmp_path)
    assert board.claim("urls", ("http", "x", 80, "/", ()), "agent") is None


def test_claim_race_has_one_winner(tmp_path):
    board = _board(tmp_path)
    entry = UrlEntry(url="http://x/race")
    board.post(entry)

    results = []
    barrier = threading.Barrier(2)

    def worker(name):
        barrier.wait()
        results.append(board.claim("urls", entry.key(), name))

    threads = [threading.Thread(target=worker, args=(f"agent{i}",)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    winners = [r for r in results if r is not None]
    assert len(winners) == 1


# ---- findings ----

def test_record_finding_persists_immediately(tmp_path):
    board = _board(tmp_path)
    recorded = board.record_finding(_finding())
    assert recorded.id and recorded.session_id == "s1"

    resumed = Blackboard(tmp_path)  # fresh instance over the same session dir
    assert resumed.state.findings[0].id == recorded.id
    assert resumed.state.target == "http://x"  # identity restored from disk


def test_record_finding_sticky_merge_on_rediscovery(tmp_path):
    board = _board(tmp_path)
    board.record_finding(_finding(confirmed=True, severity="high"))
    merged = board.record_finding(_finding(confirmed=False, severity="low"))
    assert len(board.state.findings) == 1
    assert merged.confirmed is True
    assert merged.severity == "high"


def test_save_leaves_no_tmp_file(tmp_path):
    board = _board(tmp_path)
    board.post(UrlEntry(url="http://x/"))
    assert not (tmp_path / "blackboard.json.tmp").exists()
    json.loads((tmp_path / "blackboard.json").read_text())  # valid JSON on disk


# ---- audit integration ----

def test_audit_events_for_post_and_finding(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl", session_id="s1")
    board = _board(tmp_path, audit=audit)
    board.post(UrlEntry(url="http://x/", discovered_by="recon"))
    board.record_finding(_finding())

    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    kinds = [e["kind"] for e in events]
    assert kinds == ["blackboard_post", "finding_recorded"]
    assert events[0]["surface"] == "urls" and events[0]["new"] is True
    finding_event = events[1]
    assert finding_event["vuln_class"] == "sqli"
    assert finding_event["severity"] == "info"
    assert finding_event["agent"] == "injection"
    assert finding_event["id"]
