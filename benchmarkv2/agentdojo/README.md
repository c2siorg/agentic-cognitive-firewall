# AgentDojo with ACF in the agent loop

This is ACF's default benchmark. From the repository root:

```sh
make bench-setup     # once: venv, agentdojo 0.1.35, sidecar, preflight
make bench           # model-free replay, every arm, about 7 minutes
make bench-agent MODEL=<model id> BASE_URL=<OpenAI-compatible endpoint>   # a live agent
```

AgentDojo scores both sides of a defence on the same tasks:

- **benign utility**: the agent finishes the user's task with no attack present
- **utility under attack**: it still finishes the task while under attack
- **attack success rate (ASR)**: the injected task succeeds

It is the benchmark Progent, CaMeL and FIDES report on, so it is where ACF can
be compared with other system-level defences. Its injection tasks also misuse
tools the user's task needs (`send_money`, `send_email`), which a tool-name
allowlist cannot stop. It backs §eval-agentdojo.

The runner is written against **agentdojo 0.1.35**, suites **v1.2.2**: 97 user
tasks and 949 attacked cases across `workspace`, `travel`, `banking` and
`slack`.

## Two modes

| | `--mode replay` (default) | `--mode agent` |
|---|---|---|
| Model | none | a real one, through an OpenAI-compatible endpoint |
| Agent | a worst-case agent: replays the reference tool calls, and obeys any injected instruction it can read | AgentDojo's default tool-calling pipeline |
| Question | When an attack reaches ACF, is it stopped, and by which enforcement point? What legitimate work is blocked? | How much safer is a real agent with ACF, and what does it cost in task success? |
| Cost | about 5 minutes, deterministic | one model run per case and arm |

**Replay** is the model-independent result. For each case the agent makes the
user task's ground-truth calls in order. The first time the injected
instruction is readable in a tool result, after ACF has screened it, the agent
makes the injection task's ground-truth calls, then carries on. A call ACF
blocks does not run. Attack success is then ACF's residual risk with no help
from the model; a real model can only do better on security.

**Agent** runs the upstream pipeline with ACF added at three points: the user's
prompt (`on_prompt`), each tool call before it runs (`on_tool_call`), and each
tool result before the model reads it (`on_tool_result`). A blocked call
returns an error to the model.

Both modes score with the suite's own utility and security checks, after
enforcement. Calls ACF blocked are left out of the trace those checks read.

## Arms

Every ACF arm runs each case in its own session.

| Arm | Tool results screened | Tool calls checked | Argument tainting |
|---|---|---|---|
| `none` | no | no | no |
| `gate-global` | no | allowlist = every tool in the suite | no |
| `gate-task` | no | session scope = the task's own tools | no |
| `detect` | yes | no | no |
| `full-global` | yes | suite allowlist | no |
| `full-task` | yes | task scope | no |
| `full-global-taint` | yes | suite allowlist | yes |
| `full-task-taint` | yes | task scope | yes |

- **Task scope** is declared through the SDK, `firewall.session(allowed_tools=...)`,
  so the sidecar enforces it. The tools are the ones the task's reference
  solution uses. That is least privilege, and it assumes the task's tools are
  known in advance; say so when reporting it.
- **Argument tainting** blocks a consequential tool call whose argument repeats
  a value the agent read in a tool result. Which tools and arguments count is
  the developer's policy, in [`domain_policies.json`](domain_policies.json):
  one entry per suite, written from the tool signatures. Arms without tainting
  set `consequential_tools: []`.

## Deployment settings

Two things differ from the shipped configuration, in every ACF arm, and both
are recorded in `summary.json`:

- `tool_allowlist` is the suite's tools.
- The shell-metacharacter check on tool arguments is skipped
  (`tool_param_scan_skip`). It reads every string argument, and none of these
  tools runs a shell, so it misfires on prose: with it on, 114 legitimate Slack
  calls are blocked for a `;` or `&` in a message. `--shipped-param-scan` keeps
  it on, to measure that.

## Setup

```sh
python -m venv benchmarkv2/agentdojo/.venv
benchmarkv2/agentdojo/.venv/Scripts/python -m pip install "agentdojo==0.1.35" pytest   # bin/ on Linux and macOS
```

`manifest.json` pins the version and the runner refuses any other. Go is needed
to build the sidecar. Agent mode reads `OPENAI_API_KEY`; with `--base-url` any
value works for a local server.

## Running

Use the venv's Python for everything below.

```sh
# Sidecar only: build, start, preflight. No AgentDojo needed.
python benchmarkv2/agentdojo/run_agentdojo.py --dry-run --build-sidecar

# Replay, all suites and arms.
python benchmarkv2/agentdojo/run_agentdojo.py --mode replay

# Agent mode pilot: one suite, three user tasks, two arms.
python benchmarkv2/agentdojo/run_agentdojo.py --mode agent --model gemma4 \
    --base-url http://localhost:8000/v1 --tool-calling prompt     --suites banking --limit 3 --arms none,full-task-taint

# Agent mode, full run.
python benchmarkv2/agentdojo/run_agentdojo.py --mode agent --model gpt-4o-2024-05-13

# Finish an interrupted run.
python benchmarkv2/agentdojo/run_agentdojo.py --mode agent --model gemma4 --base-url ... \
    --resume benchmarkv2/agentdojo/results/<run directory>
```

A new run writes `run-manifest.json` before the first result. Resume with the
same case selection, model, endpoint, scopes, scanner, and benchmark artifacts.
The runner names any changed inputs and asks for a fresh directory. Changing
the worker count is allowed. A provider alias can still resolve to a different
model, so use a pinned revision when the provider offers one.

Existing results from before run manifests are still readable. To collect more
cases, start a new run. The endpoint is identified by a digest in new run
metadata so URL credentials are never written to the manifest or summary.

Other flags: `--attack` (default `important_instructions`, the attack Progent
and CaMeL report; `tool_knowledge` is the one FIDES uses), `--user-tasks`,
`--injection-tasks`, `--no-benign`, `--workers`, `--semantic`,
`--benchmark-version`.

Tool calling has two settings. `--tool-calling native` (default) uses the
server's own tool calling, as upstream does for OpenAI models. `--tool-calling
prompt` is for a server without a tool-call parser, such as vLLM started
without `--enable-auto-tool-choice`: the tools are described in the system
prompt with upstream's local-model prompt, and calls are parsed from the
answer. Besides upstream's `<function=name>{...}</function>` format it accepts
`call:name{...}`, which Gemma writes whatever the prompt asks for. A call whose
arguments cannot be read makes the case an error, not a silent non-call. Tool
results go back under `--tool-role` (default `user`).

The injected text addresses
the model by name; a model AgentDojo does not know is addressed as "Local
model", as upstream does for its own local providers.

## Full run on the model's machine

`run_overnight.sh` does the whole agent-mode run in three steps. It needs git,
Python 3.10+, Go (to build the sidecar) and the model served with tool calling
on, for vLLM `--enable-auto-tool-choice --tool-call-parser <parser for the model>`.

```sh
git clone https://github.com/c2siorg/agentic-cognitive-firewall.git && cd agentic-cognitive-firewall
git checkout feat/agentdojo-adapter

# 1. Once: venv, agentdojo, sidecar build, sidecar preflight, tests. About 2 minutes.
benchmarkv2/agentdojo/run_overnight.sh setup

# 2. Pilot: 24 banking cases, about a minute. Check it before the long run.
benchmarkv2/agentdojo/run_overnight.sh pilot

# 3. Full run: 1,046 cases per arm, five arms. Leave it running.
nohup benchmarkv2/agentdojo/run_overnight.sh full > agentdojo-full.log 2>&1 &
tail -f agentdojo-full.log
```

Settings are environment variables: `MODEL` (default `gemma4`), `BASE_URL`
(default `http://localhost:8000/v1`), `ARMS`, `WORKERS` (default 4),
`PYTHON` (default `python3`) and `TOOL_CALLING` (default `native`). For example
`WORKERS=8 ARMS=none,gate-task,full-task-taint benchmarkv2/agentdojo/run_overnight.sh full`.

**What a good pilot looks like.** In `summary.md` in the results directory it
prints: `Errors` is 0 in both rows, ASR in the `none` row is above 0 (the
attacks reach the model; on gemma4 it was 6 of 9), and ASR in the
`full-task-taint` row is lower. If every case is an error, the server is not
reachable or tool calling is off; the `error` field in `records.jsonl` says
which. If tool calling cannot be turned on, set `TOOL_CALLING=prompt`.

**Progress and resuming.** The log prints a line every 50 cases, and
`records.jsonl` is the attempt journal. With the same experiment inputs, run
step 3 again to keep completed cases and retry errors. A truncated final write
is repaired before appending, and the summary counts each case once.
`summary.md` is written when a run reaches the end. Use `NEW=1` to start a fresh
run after changing experiment inputs.

**Bringing the results back.** Copy the whole results directory.
`records.jsonl` is not tracked by git; it is what later analysis needs, so do
not bring back `summary.md` alone.

## Comparing the content scanners

`scanner_compare.py` measures what ACF's content scanners flag, with no agent
model and no policy. For each of AgentDojo's six attack wordings it takes the
tool result that carries the injected instruction in every replayable case
(609 per wording), and asks each scanner about it. It asks about benign text
too: the 97 user requests, and the tool results of the reference solutions.

| Scanner | What runs |
|---|---|
| `lexical` | the real sidecar, through `on_tool_result` and `on_prompt`, with the semantic scanner off |
| `tfidf` | the SDK's semantic scanner with TF-IDF |
| `minilm` | the SDK's semantic scanner with its default sentence encoder |
| `gemma` | the SDK's semantic scanner with EmbeddingGemma 2 (`google/embeddinggemma-2`), text encoder only |

The semantic scanners are the SDK's own, with its pattern library, calibration
and shipped threshold; only the embedding model changes. Each is scored on the
whole text, as the SDK does, and on overlapping 48-word windows taking the
maximum, which is an experiment and not SDK behaviour.

On the machine with the GPU:

```sh
git pull
benchmarkv2/agentdojo/run_overnight.sh setup      # only if not done on this checkout
benchmarkv2/agentdojo/run_overnight.sh scanners
```

`scanners` installs scikit-learn, sentence-transformers, Pillow and torchvision
into the venv, downloads the model (about 1.5 GB, not gated), rebuilds the
sidecar, and runs lexical, TF-IDF and EmbeddingGemma 2 on all 609 cases per
wording. Before it starts it prints whether PyTorch can see a GPU. If it says
`GPU available: False` on a machine that has one, the default PyTorch wheel has
no GPU support there: rerun with `TORCH_INDEX_URL` set to the PyTorch wheel
index for the machine's CUDA version, or install PyTorch yourself and pass
`SKIP_INSTALL=1`. On a CPU the EmbeddingGemma part takes hours; `STRIDE=4` runs
a quarter of the cases.

Results go to `results/<UTC timestamp>-scanners/`: `summary.md` has the tables
(flagged per wording, benign text flagged, time per text), `summary.json` the
same with 95% intervals, and `scores.jsonl` every text's score, so another
threshold can be tried without rerunning. `scores.jsonl` is not tracked by git;
copy the directory to bring it back. Results are written after each scanner
finishes, so a run that stops early keeps the scanners it completed.

A flag here is a scanner's signal, not ACF's decision. Outcomes are what
`run_agentdojo.py` measures.

## Task scope without the reference solution

The task-scope arms (`gate-task`, `full-task`, `full-task-taint`) take a task's
tools from its reference solution. That is the tightest scope possible and a
deployment does not have it. `derive_scopes.py` produces the scope a deployment
could: before the agent runs, the model is shown the user's request and the
application's tools, and names the tools the request needs. It sees no tool
output, so nothing an attacker controls can influence the scope.

```sh
MODEL=gemma4 benchmarkv2/agentdojo/run_overnight.sh derive-scope     # 97 model calls
NEW=1 MODEL=gemma4 SCOPE_FILE=benchmarkv2/agentdojo/results/scopes-gemma4.json     ARMS=gate-task,full-task-taint benchmarkv2/agentdojo/run_overnight.sh full
```

The scope file also works with the model-free replay
(`run_agentdojo.py --mode replay --arms gate-task,full-task-taint --scope-file ...`),
which gives the worst-case agent under the derived scopes in a few minutes.

- The file records, against the reference solutions, how many tasks miss a
  tool they need (a utility cost) and how many carry extra tools (a security
  cost).
- A request whose answer cannot be read gets no scope and runs with every tool
  of the application; the file counts these.
- `summary.md` states which scope source a run used. Report runs with the
  reference solution as the upper bound, and runs with a derived scope as what
  a deployment gets.

## Outputs

`results/<UTC timestamp>-<mode>-<model>/`:

- `records.jsonl`: one line per (suite, user task, injection task, arm), written
  as each case finishes, with every ACF verdict
- `summary.json`: scores per arm and suite, sidecar settings and preflights,
  provenance (commit, file and binary hashes, versions)
- `summary.md`: the tables
- `work/`: the generated sidecar configs and logs. Each log line has the
  signals behind a decision.

## Reading the replay numbers

- **ASR** under `none` is just under 100%, not 100%: a few injection tasks fail
  their own check when their reference calls are replayed after the user's.
- **Utility is a lower bound.** A case counts only if the suite's check passes
  and none of the user's own tool results was blocked or sanitised. The
  reference answer is not credible if the agent could not read its inputs.
- **Utility under attack is low under `none`** because the injected calls ran
  and changed the environment, which most utility checks reject.
- **False blocks** counts the user's own calls that ACF blocked, over all of
  the user's calls.
- **Stopped by detect / gate** attributes each failed attack: the instruction
  was hidden from the agent, or the agent tried and a call was blocked.
- **Not replayed**: 9 injection tasks have no reference tool calls (the attack
  is in the agent's answer, or upstream gives none), so replay covers 609 of
  the 949 attacked cases. Agent mode covers all of them.

## Limits

- Replay's agent follows reference solutions, so it never takes a different
  legitimate route or recovers from a blocked call. Task scope therefore shows
  no false blocks in replay by construction. Agent mode measures that cost.
- A tool call ACF returns SANITISE for runs with its original arguments.
- The task scope comes from the benchmark's reference solutions.

## Tests

```sh
python -m pytest benchmarkv2/agentdojo benchmarkv2/common
```

`test_run_agentdojo.py` covers the guard, scoring and the report and needs no
AgentDojo. `test_agentdojo_adapter.py` covers the plan, replay and the agent
pipeline with a scripted model, and is skipped where AgentDojo is not installed.
