from pentai.blackboard.board import Blackboard
from pentai.blackboard.schema import FormEntry, FormInput, UrlEntry
from pentai.orchestrator.routing import (
    describe_targets,
    has_injectable_surface,
    injectable_targets,
)


def _board(tmp_path):
    return Blackboard(tmp_path / "session", target="http://target.test/")


def test_no_surface_is_not_injectable(tmp_path):
    board = _board(tmp_path)
    board.post(UrlEntry(url="http://target.test/about"))  # no query params
    assert not has_injectable_surface(board)
    assert injectable_targets(board) == []


def test_form_is_injectable(tmp_path):
    board = _board(tmp_path)
    board.post(FormEntry(action="http://target.test/login", method="POST",
                         inputs=[FormInput(name="user"), FormInput(name="pass")]))
    targets = injectable_targets(board)
    assert len(targets) == 1
    assert targets[0]["kind"] == "form"
    assert targets[0]["method"] == "POST"
    assert targets[0]["params"] == ["user", "pass"]


def test_parameterized_url_is_injectable(tmp_path):
    board = _board(tmp_path)
    board.post(UrlEntry(url="http://target.test/item?id=1&cat=2"))
    targets = injectable_targets(board)
    assert len(targets) == 1
    assert targets[0]["kind"] == "url"
    assert targets[0]["params"] == ["cat", "id"]


def test_describe_targets_lists_params(tmp_path):
    board = _board(tmp_path)
    board.post(UrlEntry(url="http://target.test/item?id=1"))
    text = describe_targets(injectable_targets(board))
    assert "http://target.test/item" in text
    assert "id" in text
