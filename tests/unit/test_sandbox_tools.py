from fakes import FakeSandbox, make_context, scripted_approval
from pentai.tools.sandbox_tools import RUN_BASH, run_bash, run_python


def test_run_bash_requires_sandbox(tmp_path):
    ctx = make_context(tmp_path, sandbox=None)
    assert "requires the session sandbox" in run_bash(ctx, "id")


def test_run_bash_formats_output(tmp_path):
    sandbox = FakeSandbox(stdout="uid=1000(agent)", exit_code=0)
    ctx = make_context(tmp_path, sandbox=sandbox)
    out = run_bash(ctx, "id")
    assert "bash exited 0" in out
    assert "uid=1000(agent)" in out
    assert sandbox.commands == ["id"]


def test_run_python_reports_stderr(tmp_path):
    sandbox = FakeSandbox(stdout="", stderr="Traceback: boom", exit_code=1)
    ctx = make_context(tmp_path, sandbox=sandbox)
    out = run_python(ctx, "raise SystemExit(1)")
    assert "python exited 1" in out
    assert "boom" in out


def test_run_bash_is_destructive_and_gated(tmp_path):
    # run_bash is in the risk registry as destructive → dispatch needs approval.
    sandbox = FakeSandbox(stdout="ran")
    ctx = make_context(tmp_path, sandbox=sandbox, approval=scripted_approval("skip"))
    out = ctx.dispatch(RUN_BASH, {"script": "id"})
    assert "skipped by operator" in out
    assert sandbox.commands == []  # denial means the script never ran
