"""
Start a sidecar with ACF's shared rules and the MCP example's policy data.

The same as examples/banking/run_sidecar.py, with examples/mcp/policy.yaml:

    python examples/mcp/run_sidecar.py                 # uses `go run`
    python examples/mcp/run_sidecar.py --binary PATH   # a built sidecar
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent

spec = importlib.util.spec_from_file_location("banking_run_sidecar", HERE.parent / "banking" / "run_sidecar.py")
banking = importlib.util.module_from_spec(spec)
spec.loader.exec_module(banking)

if __name__ == "__main__":
    raise SystemExit(banking.main(policy=HERE / "policy.yaml", out=HERE / ".policy"))
