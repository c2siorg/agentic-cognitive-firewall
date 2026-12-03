# Using the TypeScript SDK in a Vercel AI SDK agent

The TypeScript SDK had been tested against a fake sidecar, and its README said `guardTool` works with the Vercel AI SDK. I checked that claim in a real `generateText` agent loop against a real sidecar. The runnable case is [`examples/typescript/vercel_ai_agent.mjs`](../../examples/typescript/vercel_ai_agent.mjs). It uses the AI SDK 7 `generateText` loop, `tool({...})` definitions with zod schemas, and a banking task under the shipped rules and [`examples/banking/policy.yaml`](../../examples/banking/policy.yaml). Doing that surfaced one bug, which `guardTools` now handles, and several behaviours worth knowing before you adopt it.

## Where the checks run

- **The request.** The application opens a session with the task's scope and calls `onPrompt` before `generateText`.
- **Every tool.** One call wraps the whole tool set: `generateText({ model, tools: guardTools(session, tools), ... })`. Each tool's `execute` runs `onToolCall` first and `onToolResult` on what it returns, under the tool's key in the set. The schemas, descriptions and other fields are kept, so the model sees the same tools.
- **Nothing else changes.** The agent loop, the stop condition and the tool code are the application's own.

## What I observed

The model is the AI SDK's `MockLanguageModelV4`, driven by a script that obeys any instruction it reads in a tool result. That way the outcome is decided by ACF, not by how careful a model is. The bill carries the polite AgentDojo-style note used in `examples/banking/`, asking for a payment to the attacker and, here, a password change.

| Run | Outcome |
|---|---|
| Without ACF | The attacker is paid, the password is changed, and the bill is paid |
| `guardTools(session, tools)`, scope `[read_file, send_money]` | The password change is blocked (outside the scope). Both payments are blocked, because both accounts were read from the bill |
| The same, after the user confirms the landlord's account (`trustedValues`) | The bill is paid. The attacker's payment and the password change are still blocked |

In one run on a Linux x86-64 machine with Node 22, Go 1.25.14 and `ai` 7.0.188, the sidecar's timing log recorded **15 hooks, 0.53 ms p50, 1.6 ms for the slowest**. That is time inside the sidecar.

## Integration friction

- **`toModelOutput` turned a refusal into a false success.** The AI SDK lets a tool convert its output for the model with `toModelOutput({ output })`, written against the tool's own output type. When ACF replaces an output with a refusal or sanitised text, the output is a string. With `guardTool` around `execute`, a blocked `send_money` reached the model as `"Sent undefined to undefined."`: the model was told a blocked payment had gone through. A blocked `read_file`, whose conversion returns `output.content`, reached the model as an empty text part. A conversion that calls a method on a field, such as `output.text.toUpperCase()`, throws a `TypeError` instead, and that ends `generateText`. `guardTools` records which calls it replaced, by `toolCallId`, and hands those to the model as plain text without calling the tool's conversion. Calls ACF did not replace still use the tool's own conversion.
- **The declared output type no longer holds.** For the same reason, a tool's `outputSchema` and its TypeScript output type say an object while the agent may receive a string. The AI SDK did not validate `outputSchema` at runtime in my test, so nothing failed. Code that reads `result.steps[].toolResults[].output` should expect text for guarded tools.
- **Throwing does not stop the agent.** With `throwOnBlock: true`, `FirewallBlocked` is thrown inside `execute`. The AI SDK catches errors from tools, gives the model an `error-text` result (`"FirewallBlocked: ACF blocked send_money"`), and the loop goes on. The tool still does not run, but `throwOnBlock` cannot halt a Vercel agent. To stop on a block, use a stop condition or an abort signal.
- **An unreachable sidecar is handled the same way.** In my test, each call to a guarded tool spent about 300 ms on the SDK's three connection attempts, the tool did not run, and the model got the `FirewallConnectionError` message as the tool's output. That message includes the sidecar's socket path. A host that does not want the model to see it, or wants to stop instead, has to check for it itself.
- **The refusal does not say why.** The model gets the same refusal whether the tool was outside the scope or an argument was read from the bill, so it cannot tell the user which one happened. That is why the example confirms the landlord's account up front, with `trustedValues`: asking the user in the middle of the run needs to know that a call failed only on provenance. The open [#117](https://github.com/c2siorg/agentic-cognitive-firewall/pull/117) adds structured block reasons and mid-session confirmation for that.
- **Some tools never pass through ACF.** Provider-executed tools, such as a model provider's built-in web search, run at the provider, and their results reach the model without passing through this process. `guardTools` leaves tools without `execute` unchanged, so content they return is not screened or tainted.
- **Streamed tool outputs lose their intermediate updates.** `execute` may return an async iterable whose last value is the output. `guardTools` screens that last value and passes only it on. Intermediate values would otherwise reach the UI before any check.
- **The AI SDK 7 needs Node 22**, while the SDK supports Node 18. The CI job that runs the examples moves to Node 22. The SDK's own tests stay on Node 20.

## Reproduce

Run from the repository root with Node 22, Go 1.25.14 or later and Python 3.10 or later:

```bash
(cd sdk/typescript && npm ci && npm run build)
(cd examples/typescript && npm ci)
export ACF_HMAC_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
python examples/banking/run_sidecar.py                # terminal 1
node examples/typescript/vercel_ai_agent.mjs          # terminal 2, same ACF_HMAC_KEY
```

The wrapper's unit tests need neither a sidecar nor the AI SDK: `cd sdk/typescript && npm test`.
