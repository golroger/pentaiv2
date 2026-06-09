from fakes import make_context, scripted_approval
from pentai.tools.registry import spec


def _echo_spec(target_arg=""):
    return spec("echo", "echo back", {"url": {"type": "string"}}, ["url"],
                lambda ctx, **kw: f"ran with {kw}", target_arg=target_arg)


def test_dispatch_runs_safe_tool(tmp_path):
    ctx = make_context(tmp_path)
    out = ctx.dispatch(_echo_spec(), {"url": "http://target.test/"})
    assert "ran with" in out


def test_dispatch_scope_violation_returns_text_not_exception(tmp_path):
    ctx = make_context(tmp_path)
    out = ctx.dispatch(_echo_spec(target_arg="url"), {"url": "http://evil.test/"})
    assert out.startswith("SCOPE VIOLATION")
    assert "Do not retry" in out


def test_dispatch_in_scope_target_runs(tmp_path):
    ctx = make_context(tmp_path)
    out = ctx.dispatch(_echo_spec(target_arg="url"), {"url": "http://target.test/"})
    assert "ran with" in out


def test_dispatch_skips_on_approval_denial(tmp_path):
    ctx = make_context(tmp_path, approval=scripted_approval("skip"))
    # run_bash is destructive → tactical approval is required and here denied
    bash = spec("run_bash", "x", {"script": {"type": "string"}}, ["script"],
                lambda ctx, **kw: "SHOULD NOT RUN")
    out = ctx.dispatch(bash, {"script": "id"})
    assert "skipped by operator" in out


def test_dispatch_truncates_long_output(tmp_path):
    ctx = make_context(tmp_path)
    ctx.settings.tool_output_max_chars = 20
    big = spec("big", "x", {}, [], lambda ctx, **kw: "A" * 100)
    out = ctx.dispatch(big, {})
    assert out.startswith("A" * 20)
    assert "truncated" in out
