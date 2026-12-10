/**
 * Session: hook calls the sidecar treats as one agent run. Mirrors
 * sdk/python/acf/session.py.
 *
 * Within a session the sidecar remembers earlier calls: the declared task scope,
 * the values the agent read in untrusted content, and the values the user or
 * developer vouched for. That is what lets it block a tool call outside the
 * task, or one that sends money or data to a value read from a tool result.
 *
 *   const session = await fw.session({ allowedTools: ["read_file", "send_money"] });
 *   await session.onPrompt(request);
 *   const verdict = await session.onToolCall("send_money", { recipient, amount });
 */
import { randomBytes } from "node:crypto";

import type { Firewall } from "./firewall";
import { ChunkResult, FirewallError, HookResult, TaskScope } from "./models";

const SESSION_ID = /^[A-Za-z0-9._:-]{1,128}$/;

export class Session {
  private constructor(
    private readonly firewall: Firewall,
    readonly id: string,
    readonly scope: TaskScope | null,
    private readonly handle: string,
  ) {}

  /** @internal Use `Firewall.session`. */
  static async open(firewall: Firewall, scope?: TaskScope, sessionId?: string): Promise<Session> {
    const id = sessionId ?? randomBytes(16).toString("hex");
    if (!SESSION_ID.test(id)) {
      throw new FirewallError("session id must be 1-128 characters from A-Z a-z 0-9 . _ : -");
    }
    const wire: Record<string, unknown> = {};
    if (scope) {
      if (!Array.isArray(scope.allowedTools)) {
        throw new FirewallError("a task scope needs allowedTools");
      }
      wire.allowed_tools = [...scope.allowedTools];
      if (scope.trustedValues) wire.trusted_values = [...scope.trustedValues];
      if (scope.toolConstraints) wire.tool_constraints = scope.toolConstraints;
    }
    const handle = await firewall.openSession(wire, id);
    return new Session(firewall, id, scope ?? null, handle);
  }

  onPrompt(text: string): Promise<HookResult> {
    return this.firewall.call("on_prompt", text, "user", this.id, this.handle);
  }

  onContext(chunks: string[]): Promise<ChunkResult[]> {
    return this.firewall.context(chunks, this.id, this.handle);
  }

  onToolCall(name: string, params: Record<string, unknown>): Promise<HookResult> {
    return this.firewall.call("on_tool_call", { name, params }, "agent", this.id, this.handle);
  }

  onToolResult(tool: string, result: unknown): Promise<HookResult> {
    return this.firewall.toolResult(tool, result, this.id, this.handle);
  }

  onMemory(key: string, value: string, op: "read" | "write" = "write"): Promise<HookResult> {
    return this.firewall.call("on_memory", { key, value, op }, "agent", this.id, this.handle);
  }
}
