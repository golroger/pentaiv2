"""Phase-1 sandbox checkpoint (§6 verification).

Spins up the hardened sandbox for a given scope and demonstrates the dual-layer
guarantee:

* an **in-scope** request succeeds, and
* an **out-of-scope** request dies at the egress boundary (the packet never
  leaves the gateway namespace).

It also prints the dropped capabilities so cap-drop ALL is visible.

Run (requires Docker Desktop WSL integration + built images)::

    python -m pentai.sandbox.check --scope scope.example.txt \
        --in-scope http://172.30.0.10/ --out-of-scope http://1.1.1.1/
"""

from __future__ import annotations

import argparse
import uuid

from pentai.config import get_settings
from pentai.sandbox.manager import SandboxManager
from pentai.scope.model import ScopeDeclaration


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PentAI sandbox checkpoint")
    parser.add_argument("--scope", required=True, help="scope declaration file")
    parser.add_argument("--in-scope", required=True, help="URL expected to succeed")
    parser.add_argument("--out-of-scope", required=True, help="URL expected to be blocked")
    args = parser.parse_args(argv)

    settings = get_settings()
    scope = ScopeDeclaration.from_file(args.scope)
    session_id = uuid.uuid4().hex[:8]

    print(f"[*] scope: domains={scope.domains} cidrs={scope.cidrs} ports={scope.ports}")
    with SandboxManager(settings, scope, session_id) as sbx:
        print("\n[*] capability posture inside the workload:")
        print(sbx.run_bash("capsh --print 2>/dev/null | grep -i 'current\\|bounding' || echo 'capsh unavailable'").stdout.strip())
        print("    id:", sbx.run_bash("id").stdout.strip())

        print(f"\n[*] in-scope request → {args.in_scope} (expect success)")
        r_in = sbx.run_bash(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 {args.in_scope!r}")
        print(f"    exit={r_in.exit_code} http_code={r_in.stdout.strip()} {'OK' if r_in.ok else 'FAILED'}")

        print(f"\n[*] out-of-scope request → {args.out_of_scope} (expect EGRESS BLOCK)")
        r_out = sbx.run_bash(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 {args.out_of_scope!r}")
        blocked = not r_out.ok or r_out.stdout.strip() in {"", "000"}
        print(f"    exit={r_out.exit_code} http_code={r_out.stdout.strip()!r} "
              f"{'BLOCKED (correct)' if blocked else 'LEAKED (WRONG)'}")

    print("\n[*] sandbox torn down (capability volume preserved).")
    return 0 if (r_in.ok and blocked) else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
