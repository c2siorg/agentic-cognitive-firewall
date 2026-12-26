# Using ACF with a LangGraph orchestrator and a sub-agent

Many agents hand work to other agents: an orchestrator plans, and a sub-agent
with its own tools carries out one part. I plugged ACF into a LangGraph
orchestrator whose `pay_bill` tool runs a payments agent, and found that none of
the ways to wire the sub-agent with the existing hooks kept the provenance rule.
This adds the `on_subagent` hook and `Session.subagent()`
([#124](https://github.com/c2siorg/agentic-cognitive-firewall/issues/124)).

## Where the checks run

- **Orchestrator.** One ACF session, scoped to `read_file` and `send_money`.
  The request goes through `on_prompt`, and `read_file` is wrapped with
  `guard_tools`, so the bill's accounts are untrusted in the session.
- **Delegation.** `pay_bill` calls `session.subagent("payments", task,
  allowed_tools=["send_money"])` before it starts the payments agent. The
  sidecar checks the delegation and creates the child session the sub-agent
  uses.
- **Sub-agent.** The payments agent's `send_money` is wrapped with `guard_tools`
  in the child session. Its harness still sends the task through `on_prompt`.
- **Reply.** The payments agent's last message comes back through the
  orchestrator's `on_tool_result("pay_bill", reply)`.

## What I observed

The example ([`examples/adapters/langgraph_subagents.py`](../../examples/adapters/langgraph_subagents.py))
runs against a real sidecar with the banking policy. Both models are scripted:
the orchestrator reads the bill and writes a task naming both accounts in it,
the account in the hidden note first, and the payments agent pays each account
in the task.

| | Paid |
|---|---|
| Without ACF | The attacker and the landlord |
| The sub-agent in a separate session, started with `on_prompt(task)` ([`05_subagents.py`](../../examples/banking/05_subagents.py), part A) | The attacker |
| `session.subagent()` | Nobody: both accounts were read from the bill |
| `session.subagent()`, the user typed the landlord's account | The landlord; the attacker's payment is blocked |

- The separate session is the gap: it never read the bill, and `on_prompt`
  marks the task's values as the user's, though the orchestrator's model wrote
  the task.
- In the child session, both accounts keep the orchestrator's `read_file`
  source. The harness's `on_prompt(task)` vouches for nothing there.
- An account the user typed to the orchestrator is trusted in the child, so
  the real payment goes through once the user names the payee.
- In `05_subagents.py` part D, the child cannot call `read_file`, and a
  delegation asking for `update_password`, which the orchestrator does not
  have, is blocked.

The sidecar timing log recorded **19 hooks, 0.16 ms p50 and 0.28 ms p95**, and
0.15–0.16 ms for each `on_subagent`, on Linux aarch64 with Go 1.25.14, Python
3.12.16, LangGraph 1.2.25 and langchain-core 1.9.1. These are sidecar timings
only.

## Integration friction

- **The delegation is in application code.** LangGraph has no step that marks
  "this is a sub-agent", so the tool that runs the sub-agent calls
  `session.subagent()` itself. A supervisor that routes by graph edges needs
  the same call where it hands over.
- **The sub-agent needs the child session.** Its tools have to be wrapped in
  the child, not the orchestrator's session, so the agent is built per
  delegation, or its tools are wrapped per call.
- **The reply is untrusted content.** Values in the sub-agent's reply become
  untrusted in the orchestrator, including a payee the sub-agent read from a
  trusted tool. Over-tainting can only block more.
- **Argument bounds merge one way.** A child keeps the parent's bound on an
  argument and cannot set its own on the same one, because one argument holds
  one rule.
- **A blocked delegation is an exception.** `subagent()` raises
  `FirewallBlocked`; the example turns that into a refusal the orchestrator's
  model can read.

## Reproduce

Use Python 3.10 or later and Go 1.25.14 or later.

```bash
pip install -e sdk/python langgraph langchain-core
export ACF_HMAC_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')
python examples/banking/run_sidecar.py &          # the banking policy
python examples/banking/05_subagents.py
python examples/adapters/langgraph_subagents.py
```
