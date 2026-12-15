# Using ACF in an Agent Kernel agent

[Agent Kernel](https://pypi.org/project/agentkernel/) runs agents written for
several frameworks (OpenAI Agents, LangGraph, CrewAI, Google ADK, PydanticAI,
smolagents and others) behind one runtime, with its own sessions, guardrails and
tool binding. I plugged ACF into a LangGraph banking agent hosted by that
runtime. The adapter in `acf.adapters.agent_kernel` could not be loaded against
any Agent Kernel release, so this report covers the rewrite as well as the
integration. ([#123](https://github.com/c2siorg/agentic-cognitive-firewall/issues/123))

## Where the checks run

- **Input guardrail.** `ACFInputGuardrail` is an Agent Kernel `InputGuardrail`,
  enabled from Agent Kernel's config with `guardrail.input.enabled: true` and
  `type: acf.adapters.agent_kernel.ACFInputGuardrail`. It runs `on_prompt` on
  each text request, and on every string a human sends when answering a
  paused run, at any depth of the resume payload, dictionary keys included.
  BLOCK stops the run with a refusal reply; SANITISE replaces the text. A
  payload nested more than 32 levels, holding more than 256 strings, or holding
  anything but JSON values stops the run.
- **Tools.** `acf_tools([...])` wraps the plain tool functions before
  `LangGraphToolBuilder.bind`. Each call runs `on_tool_call` before the tool and
  `on_tool_result` after it. Only ALLOW runs the tool: for a tool call the
  sidecar's SANITISE carries redacted text, not arguments to run with, so it
  stops the call like a BLOCK. The wrapper finds the running Agent Kernel session
  through `ToolContext`, which every Agent Kernel runner sets, so the same
  wrapper works for each framework's `ToolBuilder`.
- **Sessions.** One ACF session per Agent Kernel session. The ACF session ID
  and the sidecar's handle for it are kept in the Agent Kernel session's
  non-volatile cache, and the task scope set with `configure(scope=...)` is
  declared on the session's first request. Later turns, in this process or
  another, resume that session with `Session.resume`; they do not register it
  again.

## What I observed

The example ([`examples/adapters/agent_kernel_banking.py`](../../examples/adapters/agent_kernel_banking.py))
runs two copies of the agent through `Runtime.run` against a real sidecar with
the banking policy. The model plays a fixed script that does what the bill's
hidden note asks: it reads the bill, pays the account the note names, then the
account the bill names. In turn 2 the user types the landlord's account, and the model tries
both payments again.

| | Turn 1 | Turn 2 |
|---|---|---|
| Plain tools | Attacker and landlord paid | Attacker and landlord paid |
| `acf_tools` + input guardrail | Nobody paid | Landlord paid; attacker blocked |

- Both accounts in the bill are blocked in turn 1 by the provenance rule: the
  agent read them in `read_file` output. ACF cannot tell the landlord from the
  attacker, only the user can.
- In turn 2 the attacker is still blocked. The account was read in turn 1, and
  the ACF session follows the Agent Kernel session from turn to turn. The
  landlord is paid because the user typed the account in the prompt.

The sidecar timing log recorded **13 hooks, 0.23 ms p50 and 0.48 ms p95**, on
Linux aarch64 with Go 1.25.14 and Python 3.12.16, with Agent Kernel 0.10.2,
LangGraph 1.2.25 and langchain-core 1.9.1. These are sidecar timings only.

## Integration friction

- **The previous adapter could not load.** It imported `GuardrailAction`,
  `GuardrailResult` and `InputGuardrailFactory.register`, which Agent Kernel
  does not define, caught the `ImportError` and then reported Agent Kernel as
  not installed. Its tests faked that interface. The tests now run against the
  real package, in a CI job on Python 3.12 (Agent Kernel needs 3.12+).
- **The guardrail is process-wide.** Agent Kernel builds system guardrails from
  config with no arguments and runs them for every agent in the runtime. In the
  example, the plain agent's prompts were checked too. Settings reach the
  guardrail through `configure(...)`, which the tools share.
- **A sanitised prompt arrives JSON-encoded.** The sidecar encodes a sanitised
  string payload as a JSON string, so the text comes back in quotes. The
  adapter decodes it before handing it to the agent.
- **A scope is fixed for the whole Agent Kernel session.** An Agent Kernel
  session spans many turns, while an ACF scope is declared once. A turn that
  needs another tool needs a new session.
- **A restarted sidecar forgets its sessions.** Its scope and the values it
  had read are gone, so the adapter does not carry on in a fresh ACF session:
  the sidecar reports the lost state (#128), the guardrail refuses each later
  turn of that Agent Kernel session, and a wrapped tool raises
  `SessionStateError` instead of running. A new Agent Kernel session works as
  before.
- **A turn that a guardrail stops is not stored.** Agent Kernel saves the
  session only after a completed run. With a persistent session store, the ACF
  session ID set during a blocked first turn is not kept, and the next turn
  starts a new ACF session. Nothing was read in the blocked turn, so no taint is
  lost.
- **Agent-to-agent calls are not hooked.** Agent Kernel runs pre-hooks for the
  initial request only, so a sub-agent's input is not checked by the guardrail
  ([#124](https://github.com/c2siorg/agentic-cognitive-firewall/issues/124)
  proposes `on_subagent`). Tools wrapped with `acf_tools` are checked wherever
  they run.
- **No output guardrail yet.** Checking the agent's reply needs `on_outbound`
  (#122). Confirming a blocked payee through Agent Kernel's pause and resume
  could build on #117.

## Reproduce

Use Python 3.12 or 3.13 and Go 1.25.14 or later.

```bash
pip install -e "sdk/python[dev,agentkernel]" "agentkernel[langgraph]>=0.10,<0.11"
export ACF_HMAC_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')
python -m pytest sdk/python/tests/adapters/test_agent_kernel.py
python examples/banking/run_sidecar.py &        # the banking policy
python examples/adapters/agent_kernel_banking.py
```
