# Using ACF in B0Bot’s LangGraph chat

B0Bot is a cybersecurity news application. Its Flask `/chat` route runs a LangGraph workflow for article Q&A, news search, and digest subscriptions. I added ACF to the existing chat flow and checked what it took to screen third-party article text before inference and protect a database write. [B0Bot integration](https://github.com/sahilshingate01/b0bot/commit/aa39240aa82e5085b43034b647e989bb3a0d1e7d)

## Where the checks run

- **Chat input.** Each protected request gets a fresh ACF session. The route checks the prompt before invoking the graph. Article Q&A has an empty tool scope. An explicit subscription request can declare `create_subscriber`, with `frequency` limited to `daily` or `weekly`.
- **Article context.** The grounded responder checks the title, source, body, and summary with `on_context`. It passes only admitted or sanitised fields to the model and withholds the article when a field is blocked.
- **Subscription write.** The notification node calls `on_tool_call` with the exact arguments it will pass to the database adapter. The B0Bot policy marks `create_subscriber` as consequential and `email` as sensitive. The application also requires explicit consent in the checked turn. [Application policy](https://github.com/sahilshingate01/b0bot/blob/aa39240aa82e5085b43034b647e989bb3a0d1e7d/api-service/config/acf_policy.yaml)

## What I observed

The tests run through B0Bot’s Flask route and compiled graph, with an actual ACF sidecar and temporary PostgreSQL database. The model provider is stubbed, and neutral test markers exercise `BLOCK` and `SANITISE` through the shipped Rego rules. Article Q&A and subscription creation are separate graph paths.

- A normal article reached the model request and returned a grounded response. A sanitised article reached the model with the replacement text. A blocked article never reached the model, even with an old grounded answer available in the cache.
- A simulated intent-classification error routed an explanatory request to the subscription node. The sidecar blocked the out-of-scope action and PostgreSQL had zero subscriber rows. An explicit weekly subscription passed and created the expected row.
- A blocked prompt stopped before graph execution. An unavailable sidecar returned HTTP 503 before the graph or database write.

In one serial run on Apple Silicon macOS with Go 1.27.3, Python 3.11.16, and PostgreSQL 18.6, the sidecar timing log recorded **23 hooks, 0.11 ms p50 and 0.31 ms p95**. These are sidecar timings from the test run. Model and database time are outside that measurement.

## Integration friction

- The existing grounded-answer cache is keyed by article ID and question. The protected flow bypasses it so that a cache hit cannot skip screening or serve an answer produced before screening was enabled. This adds an inference on repeat questions.
- Guarded subscriptions require the request, email, and topics in one turn. This keeps write authority tied to the currently checked request. It adds friction to B0Bot’s existing multi-turn subscription flow.
- The pinned Python SDK returns JSON-encoded sanitised text for prompt and context hooks. B0Bot decodes it before sending the replacement to the model. [SDK issue #101](https://github.com/c2siorg/agentic-cognitive-firewall/issues/101)

## Reproduce

Use Python 3.11, Go 1.25.14 or later, and PostgreSQL server tools (`pg_config`, `initdb`, and `pg_ctl`). Run as a regular user on macOS or Linux.

```bash
integration_dir=$(mktemp -d)
git clone https://github.com/c2siorg/agentic-cognitive-firewall.git "$integration_dir/acf"
git -C "$integration_dir/acf" checkout 9c9a304645317b74bc8abe67adcc4800a61dfacd
git clone https://github.com/sahilshingate01/b0bot.git "$integration_dir/b0bot"
git -C "$integration_dir/b0bot" checkout aa39240aa82e5085b43034b647e989bb3a0d1e7d
python3.11 -m venv "$integration_dir/venv"
. "$integration_dir/venv/bin/activate"
cd "$integration_dir/b0bot/api-service"
python -m pip install -r requirements.txt "$integration_dir/acf/sdk/python"
HF_HOME="$integration_dir/hf-cache" HF_HUB_OFFLINE=1 \
  B0BOT_ACF_CHECKOUT="$integration_dir/acf" \
  ACF_TIMING_LOG="$integration_dir/sidecar-timing.jsonl" \
  python -m pytest tests/test_acf_chat.py -q
```

The six cases run without model credentials, Redis, or an existing database. For a manual run with B0Bot’s normal services, use its [setup guide](https://github.com/sahilshingate01/b0bot/blob/aa39240aa82e5085b43034b647e989bb3a0d1e7d/README.md#run-chat-with-agentic-cognitive-firewall).
