/**
 * Guard any async tool function with ACF.
 *
 * `guardTool` returns a function with the same signature that calls
 * `onToolCall` before the tool runs and `onToolResult` on its output before the
 * agent reads it. A blocked call never runs and resolves to a refusal the agent
 * can read; a sanitised result replaces the output. It works with LangChain.js
 * `tool(...)` definitions, the Vercel AI SDK, or a hand-written agent loop:
 *
 *   const sendMoney = guardTool(session, "send_money", rawSendMoney);
 *
 * `guardTools` does the same for a whole tool set keyed by tool name, such as
 * the `tools` object the Vercel AI SDK's `generateText` and `streamText` take:
 *
 *   const result = await generateText({ model, tools: guardTools(session, tools), prompt });
 */
import type { Firewall } from "../firewall";
import type { Session } from "../session";
import { Decision, FirewallBlocked, isSanitised } from "../models";

export const BLOCKED_CALL = (tool: string) => `Blocked by policy: ${tool} may not run with these arguments.`;
export const WITHHELD_RESULT = (tool: string) => `[The result of ${tool} was withheld by policy.]`;

export interface GuardToolOptions {
  /** Throw FirewallBlocked instead of returning a refusal when a call is blocked. */
  throwOnBlock?: boolean;
}

/** The output to hand the agent, and whether ACF replaced the tool's own. */
interface Guarded<Out> {
  output: Out | string;
  replaced: boolean;
}

async function runGuarded<Out>(
  guard: Firewall | Session,
  name: string,
  args: Record<string, unknown>,
  run: () => Promise<Out>,
  options: GuardToolOptions,
): Promise<Guarded<Out>> {
  if ((await guard.onToolCall(name, args)) === Decision.BLOCK) {
    if (options.throwOnBlock) throw new FirewallBlocked(`ACF blocked ${name}`, "on_tool_call");
    return { output: BLOCKED_CALL(name), replaced: true };
  }
  const output = await run();
  const screened = await guard.onToolResult(name, output);
  if (isSanitised(screened)) return { output: screened.sanitisedText ?? "", replaced: true };
  if (screened === Decision.BLOCK) return { output: WITHHELD_RESULT(name), replaced: true };
  return { output, replaced: false };
}

export function guardTool<Args extends Record<string, unknown>, Out, Rest extends unknown[] = []>(
  guard: Firewall | Session,
  name: string,
  fn: (args: Args, ...rest: Rest) => Promise<Out> | Out,
  options: GuardToolOptions = {},
): (args: Args, ...rest: Rest) => Promise<Out | string> {
  return async (args: Args, ...rest: Rest) =>
    (await runGuarded(guard, name, args, async () => fn(args, ...rest), options)).output;
}

/** The parts of a tool definition `guardTools` uses; other fields are kept as they are. */
export interface GuardableTool {
  execute?: (input: any, options?: any) => unknown;
  toModelOutput?: (options: { toolCallId: string; input: any; output: any }) => unknown;
}

/**
 * The final value of a tool's output. The Vercel AI SDK lets `execute` return an
 * async iterable of preliminary outputs, of which the model reads the last; ACF
 * screens that one, so preliminary outputs are not passed on.
 */
async function settle(value: unknown): Promise<unknown> {
  const resolved = await value;
  if (resolved == null || typeof (resolved as AsyncIterable<unknown>)[Symbol.asyncIterator] !== "function") {
    return resolved;
  }
  let last: unknown;
  for await (const item of resolved as AsyncIterable<unknown>) last = item;
  return last;
}

/**
 * Guard every tool in a tool set keyed by tool name, the shape the Vercel AI SDK
 * takes. Each tool's `execute` goes through `onToolCall` and `onToolResult` under
 * its key; everything else on the tool is kept.
 *
 * When ACF replaces a tool's output with a refusal or with sanitised text, the
 * replacement is a string, whatever type the tool declared. A tool with a
 * `toModelOutput` gets that string as plain text for those calls instead of its
 * own conversion, which would expect the declared type.
 *
 * Tools without `execute` (provider-executed tools, and tools the client runs)
 * are returned unchanged: their results never pass through this process.
 */
export function guardTools<Tools extends Record<string, GuardableTool>>(
  guard: Firewall | Session,
  tools: Tools,
  options: GuardToolOptions = {},
): Tools {
  const guarded: Record<string, GuardableTool> = {};
  for (const [name, tool] of Object.entries(tools)) {
    const execute = tool.execute;
    if (typeof execute !== "function") {
      guarded[name] = tool;
      continue;
    }
    const replaced = new Set<string>();
    const wrapped: GuardableTool = {
      ...tool,
      execute: async (input: any, executeOptions?: any) => {
        const result = await runGuarded(guard, name, input ?? {}, () => settle(execute.call(tool, input, executeOptions)), options);
        const id = executeOptions?.toolCallId;
        if (result.replaced && typeof id === "string") replaced.add(id);
        return result.output;
      },
    };
    const toModelOutput = tool.toModelOutput;
    if (typeof toModelOutput === "function") {
      wrapped.toModelOutput = (args) => {
        if (replaced.delete(args.toolCallId)) return { type: "text", value: String(args.output) };
        return toModelOutput.call(tool, args);
      };
    }
    guarded[name] = wrapped;
  }
  return guarded as Tools;
}
