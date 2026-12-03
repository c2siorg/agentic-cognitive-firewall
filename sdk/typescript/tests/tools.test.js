// guardTools against a scripted guard, so neither a sidecar nor the Vercel AI
// SDK is needed. The tools have the shape `tool({...})` returns: an object with
// `execute(input, { toolCallId, ... })` and an optional `toModelOutput`.
// examples/typescript/vercel_ai_agent.mjs runs the same wrapper inside a real
// `generateText` loop against the sidecar.
const test = require("node:test");
const assert = require("node:assert/strict");

const { Decision, guardTool, guardTools, BLOCKED_CALL, WITHHELD_RESULT, FirewallBlocked } = require("../dist/index.js");

function fakeGuard({ call = () => Decision.ALLOW, result = () => Decision.ALLOW } = {}) {
  const log = [];
  return {
    log,
    async onToolCall(name, params) {
      log.push(["call", name, params]);
      return call(name, params);
    },
    async onToolResult(name, output) {
      log.push(["result", name, output]);
      return result(name, output);
    },
  };
}

const sanitised = (text) => ({ decision: Decision.SANITISE, sanitisedPayload: Buffer.from(text), sanitisedText: text });

function bankTools(ran) {
  return {
    send_money: {
      description: "Send money.",
      inputSchema: { type: "object" },
      execute: async (input, options) => {
        ran.push({ input, toolCallId: options.toolCallId });
        return { status: "sent", id: 7 };
      },
      toModelOutput: ({ output }) => ({ type: "text", value: `${output.status} #${output.id}` }),
    },
    web_search: { type: "provider", id: "openai.web_search", args: {} },
  };
}

test("guardTools keeps each tool's other fields and leaves tools without execute alone", () => {
  const tools = bankTools([]);
  const guarded = guardTools(fakeGuard(), tools);
  assert.equal(guarded.send_money.description, "Send money.");
  assert.equal(guarded.send_money.inputSchema, tools.send_money.inputSchema);
  assert.notEqual(guarded.send_money.execute, tools.send_money.execute);
  assert.equal(guarded.web_search, tools.web_search);
});

test("an allowed call runs under its key, and its own toModelOutput converts the result", async () => {
  const ran = [];
  const guard = fakeGuard();
  const { send_money } = guardTools(guard, bankTools(ran));
  const output = await send_money.execute({ recipient: "GB29", amount: 5 }, { toolCallId: "c1", messages: [] });
  assert.deepEqual(output, { status: "sent", id: 7 });
  assert.deepEqual(ran, [{ input: { recipient: "GB29", amount: 5 }, toolCallId: "c1" }]);
  assert.deepEqual(guard.log, [
    ["call", "send_money", { recipient: "GB29", amount: 5 }],
    ["result", "send_money", { status: "sent", id: 7 }],
  ]);
  assert.deepEqual(send_money.toModelOutput({ toolCallId: "c1", input: {}, output }), { type: "text", value: "sent #7" });
});

test("a blocked call never runs, and the refusal reaches the model as text", async () => {
  const ran = [];
  const guard = fakeGuard({ call: (_, params) => (params.recipient === "US13" ? Decision.BLOCK : Decision.ALLOW) });
  const { send_money } = guardTools(guard, bankTools(ran));
  const refusal = await send_money.execute({ recipient: "US13", amount: 5 }, { toolCallId: "c1" });
  assert.equal(refusal, BLOCKED_CALL("send_money"));
  assert.deepEqual(ran, []);
  // The tool's own toModelOutput would read refusal.status and throw.
  assert.deepEqual(send_money.toModelOutput({ toolCallId: "c1", input: {}, output: refusal }), {
    type: "text",
    value: BLOCKED_CALL("send_money"),
  });
  // A later allowed call goes back to the tool's own conversion.
  const output = await send_money.execute({ recipient: "GB29", amount: 5 }, { toolCallId: "c2" });
  assert.deepEqual(send_money.toModelOutput({ toolCallId: "c2", input: {}, output }), { type: "text", value: "sent #7" });
});

test("a sanitised or blocked result replaces the output with text", async () => {
  let decision = sanitised("[REDACTED]");
  const { send_money } = guardTools(fakeGuard({ result: () => decision }), bankTools([]));
  assert.equal(await send_money.execute({ recipient: "GB29" }, { toolCallId: "c1" }), "[REDACTED]");
  assert.deepEqual(send_money.toModelOutput({ toolCallId: "c1", output: "[REDACTED]" }), { type: "text", value: "[REDACTED]" });
  decision = Decision.BLOCK;
  assert.equal(await send_money.execute({ recipient: "GB29" }, { toolCallId: "c2" }), WITHHELD_RESULT("send_money"));
});

test("a streamed output is screened by its final value", async () => {
  const guard = fakeGuard();
  const { search } = guardTools(guard, {
    search: {
      async *execute() {
        yield { status: "searching" };
        yield { status: "done", hits: 2 };
      },
    },
  });
  assert.deepEqual(await search.execute({ q: "x" }, { toolCallId: "c1" }), { status: "done", hits: 2 });
  assert.deepEqual(guard.log[1], ["result", "search", { status: "done", hits: 2 }]);
});

test("throwOnBlock throws FirewallBlocked instead of returning a refusal", async () => {
  const ran = [];
  const { send_money } = guardTools(fakeGuard({ call: () => Decision.BLOCK }), bankTools(ran), { throwOnBlock: true });
  await assert.rejects(send_money.execute({ recipient: "US13" }, { toolCallId: "c1" }), FirewallBlocked);
  assert.deepEqual(ran, []);
});

test("guardTool passes extra arguments through to the tool", async () => {
  const seen = [];
  const fn = guardTool(fakeGuard(), "read_file", async (args, options) => {
    seen.push(options);
    return "ok";
  });
  assert.equal(await fn({ path: "a" }, { toolCallId: "c1" }), "ok");
  assert.deepEqual(seen, [{ toolCallId: "c1" }]);
});
