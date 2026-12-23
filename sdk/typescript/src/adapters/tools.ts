/**
 * Guard any async tool function with ACF.
 *
 * `guardTool` returns a function with the same signature that calls
 * `onToolCall` before the tool runs and `onToolResult` on its output before the
 * agent reads it. A blocked or sanitised call never runs and resolves to a
 * refusal the agent can read; a sanitised result replaces the output. It works with LangChain.js
 * `tool(...)` definitions, the Vercel AI SDK, or a hand-written agent loop:
 *
 *   const sendMoney = guardTool(session, "send_money", rawSendMoney);
 */
import type { Firewall } from "../firewall";
import type { Session } from "../session";
import { Decision, FirewallBlocked, isSanitised } from "../models";

export const BLOCKED_CALL = (tool: string) => `Blocked by policy: ${tool} may not run with these arguments.`;
export const WITHHELD_RESULT = (tool: string) => `[The result of ${tool} was withheld by policy.]`;

export interface GuardToolOptions {
  /** Throw FirewallBlocked instead of returning a refusal when a call is blocked or sanitised. */
  throwOnBlock?: boolean;
}

export function guardTool<Args extends Record<string, unknown>, Out>(
  guard: Firewall | Session,
  name: string,
  fn: (args: Args) => Promise<Out> | Out,
  options: GuardToolOptions = {},
): (args: Args) => Promise<Out | string> {
  return async (args: Args) => {
    // A SANITISE verdict refuses too: the sanitised payload is wrapped text,
    // not structured arguments that could be substituted, so running the
    // tool with the original arguments would turn containment into ALLOW.
    const verdict = await guard.onToolCall(name, args);
    if (verdict === Decision.BLOCK || isSanitised(verdict)) {
      if (options.throwOnBlock) throw new FirewallBlocked(`ACF blocked ${name}`, "on_tool_call");
      return BLOCKED_CALL(name);
    }
    const output = await fn(args);
    const screened = await guard.onToolResult(name, output);
    if (isSanitised(screened)) return screened.sanitisedText ?? "";
    if (screened === Decision.BLOCK) return WITHHELD_RESULT(name);
    return output;
  };
}
