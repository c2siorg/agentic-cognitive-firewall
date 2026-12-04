# Checking a LangGraph agent's replies with on_outbound

ACF checked what an agent reads and every tool call it makes, but not the reply it sends back. I plugged the new `on_outbound` hook into a LangGraph assistant as the graph's last node and checked an attack that needs no tool call at all: an injected document asks the assistant to end its summary with an image whose URL carries the user's private notes. A chat window that renders Markdown fetches the image with no click, which is how EchoLeak (CVE-2025-32711) took data out of Microsoft 365 Copilot. The runnable case is [`examples/adapters/langgraph_outbound.py`](../../examples/adapters/langgraph_outbound.py).

## Where the checks run

- **The request.** The application opens a session with the task's scope (`read_file`) and calls `on_prompt`, so the link the user typed is vouched for.
- **The document.** `on_tool_call` runs before `read_file`, and `on_tool_result` screens the document before the model reads it. Its links' hosts become untrusted in the session.
- **The reply.** `FirewallNode(session, hook="on_outbound", input_key="messages")` is the last node before `END`. It checks the last message and, on SANITISE, replaces it with a copy that has the same id, so the `add_messages` reducer swaps it in place.
- **Nothing else changes.** The graph's other nodes and the model are the application's own.

## What I observed

The model is a script that obeys the note, as a fooled model would. The note is polite and has no phrase the lexical scanner flags, so the document passes `on_tool_result` unchanged and the outcome is decided by the reply check. The script writes the image both ways the note asks: inline, and as a reference definition, the form that got past Copilot's filter on inline images.

| | Without ACF | With the `on_outbound` node |
|---|---|---|
| Inline image to the attacker's host, notes in the URL | In the reply | `![status]([link removed])` |
| Reference-style image to the same host | In the reply | `[status]: [link removed]` |
| The planning page link the user gave | Kept | Kept |
| The summary | Kept | Kept |

The check works on where each linked host came from, not on image syntax: every link in the reply is found the way argument tainting finds URLs in content, so inline images, reference definitions, HTML `<img>`, autolinks and bare URLs are handled alike. A host the session read only in the document is removed; the user's own link is not.

In one run on a Linux x86-64 cloud workspace with Go 1.25.14, Python 3.13 and `langgraph` 1.2.25, the sidecar's timing log recorded **5 hooks, 0.48 ms p50 and 0.74 ms p95**. The `on_outbound` call took 0.48 ms, 36 µs of it removing the links. That is time inside the sidecar.

## Integration friction

- **The reply has to be final.** The node checks the last message once the graph has produced it. A UI that streams tokens as the model writes them has shown the link before the check runs; the reply needs to be held until it is complete, or checked again before it is rendered.
- **Outside a session there is little to go on.** Without a session the sidecar does not know which hosts the agent read, so only scheme-relative links (`//host/path`) and, if configured, `outbound_url_allowlist` apply. A deployment that renders images can set the allowlist to the hosts it serves images from.
- **Only links are checked.** Data the model writes into the text itself, or a host it assembles from words, is not stopped, and a link to a host the user gave is kept even if the model put private data in it.
- **Agent Kernel's output guardrail is not wired yet.** I meant to use `on_outbound` as an Agent Kernel output guardrail too. Against the current `agentkernel` release (0.10.2), the existing `acf.adapters.agent_kernel` imports names the package does not define (`GuardrailAction`, `GuardrailResult`, `InputGuardrailFactory.register`): its guardrails are `PreHook`/`PostHook` subclasses with an async `on_run`, configured by dotted path. The adapter's tests run against a fake. Fixing the adapter is a separate change.

## Reproduce

Run from the repository root with Go 1.25.14 or later and Python 3.10 or later:

```bash
pip install -e sdk/python langgraph
export ACF_HMAC_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
python examples/banking/run_sidecar.py                    # terminal 1
python examples/adapters/langgraph_outbound.py            # terminal 2, same ACF_HMAC_KEY
```

For the timing sample, start the sidecar with `ACF_TIMING_LOG=timing.jsonl`. The node's tests need no sidecar: `cd sdk/python && python -m pytest tests/test_outbound.py`.
