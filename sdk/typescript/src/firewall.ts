/**
 * Firewall: the policy enforcement point for a Node agent. Each hook builds a
 * RiskContext, signs it, sends it to the sidecar, and returns its decision.
 * The payload shapes match sdk/python/acf/firewall.py, so both SDKs talk to the
 * same sidecar and policies.
 *
 *   onPrompt(text)               the user's request
 *   onContext(chunks)            retrieved documents, one decision per chunk
 *   onToolCall(name, params)     before a tool runs
 *   onToolResult(tool, result)   before the model reads a tool's output
 *   onMemory(key, value, op)     memory reads and writes
 *   session(scope?)              a sequence of calls the sidecar treats as one run
 */
import { Session } from "./session";
import { MANAGED_SESSION_VERSION, VERSION } from "./frame";
import { DEFAULT_SOCKET_PATH, Transport } from "./transport";
import {
  ChunkResult,
  Decision,
  decisionFromByte,
  FirewallError,
  FrameError,
  HookResult,
  isSanitised,
  SanitiseResult,
  SessionStateError,
  TaskScope,
} from "./models";

export interface FirewallOptions {
  /** Socket or pipe path. Default: ACF_SOCKET_PATH, else /tmp/acf.sock or \\.\pipe\acf. */
  socketPath?: string;
  /** HMAC key bytes. Default: ACF_HMAC_KEY, hex-encoded. */
  hmacKey?: Buffer;
  /** Per-request timeout in milliseconds. */
  timeoutMs?: number;
}

export class Firewall {
  private readonly transport: Transport;

  constructor(options: FirewallOptions = {}) {
    let key = options.hmacKey;
    if (!key) {
      const raw = process.env.ACF_HMAC_KEY ?? "";
      if (!raw) throw new FirewallError("No HMAC key provided. Pass hmacKey or set ACF_HMAC_KEY (hex).");
      if (!/^([0-9a-fA-F]{2})+$/.test(raw)) throw new FirewallError("ACF_HMAC_KEY is not valid hex");
      key = Buffer.from(raw, "hex");
    }
    const path = options.socketPath ?? process.env.ACF_SOCKET_PATH ?? DEFAULT_SOCKET_PATH;
    this.transport = new Transport(path, key, options.timeoutMs);
  }

  /** Start a session. With a scope, the sidecar enforces it for every call in the session. */
  async session(scope?: TaskScope, sessionId?: string): Promise<Session> {
    return Session.open(this, scope, sessionId);
  }

  onPrompt(text: string): Promise<HookResult> {
    return this.call("on_prompt", text, "user", "");
  }

  onContext(chunks: string[]): Promise<ChunkResult[]> {
    return this.context(chunks, "");
  }

  onToolCall(name: string, params: Record<string, unknown>): Promise<HookResult> {
    return this.call("on_tool_call", { name, params }, "agent", "");
  }

  onToolResult(tool: string, result: unknown): Promise<HookResult> {
    return this.toolResult(tool, result, "");
  }

  onMemory(key: string, value: string, op: "read" | "write" = "write"): Promise<HookResult> {
    return this.call("on_memory", { key, value, op }, "agent", "");
  }

  // ── shared with Session ─────────────────────────────────────────────────

  /** @internal */
  async context(chunks: string[], sessionId: string, sessionHandle?: string): Promise<ChunkResult[]> {
    const results: ChunkResult[] = [];
    for (const chunk of chunks) {
      const result = await this.call("on_context", chunk, "rag", sessionId, sessionHandle);
      results.push(
        isSanitised(result)
          ? { original: chunk, decision: Decision.SANITISE, sanitisedText: result.sanitisedText }
          : { original: chunk, decision: result, sanitisedText: null },
      );
    }
    return results;
  }

  /** @internal */
  async toolResult(tool: string, result: unknown, sessionId: string, sessionHandle?: string): Promise<HookResult> {
    const text = typeof result === "string" ? result : JSON.stringify(result);
    const decision = await this.call("on_tool_result", { tool, result: text }, "tool_output", sessionId, sessionHandle);
    if (isSanitised(decision) && decision.sanitisedText) {
      // The sidecar wraps a sanitised object payload as {"sanitised": text}.
      try {
        const wrapped = JSON.parse(decision.sanitisedText);
        if (wrapped && typeof wrapped.sanitised === "string") decision.sanitisedText = wrapped.sanitised;
      } catch {
        // Not wrapped: keep the text as it is.
      }
    }
    return decision;
  }

  /** @internal Register a session and require a handle from a compatible sidecar. */
  async openSession(scope: Record<string, unknown>, sessionId: string): Promise<string> {
    let response;
    try {
      response = await this.send("on_session_start", scope, "developer", sessionId, MANAGED_SESSION_VERSION);
    } catch (error) {
      if (error instanceof FrameError) {
        throw new FirewallError("the sidecar did not acknowledge managed session registration");
      }
      throw error;
    }
    if (decisionFromByte(response.decision) !== Decision.ALLOW) {
      throw new FirewallError("the sidecar rejected the task scope or session registration");
    }
    try {
      const ack = JSON.parse(response.sanitisedPayload.toString("utf8"));
      if (ack?.session_protocol === 1 && typeof ack.session_handle === "string" &&
          /^[0-9a-f]{32}$/.test(ack.session_handle)) {
        return ack.session_handle;
      }
    } catch {
      // A malformed response does not acknowledge registration.
    }
    throw new FirewallError("the sidecar did not acknowledge managed session registration");
  }

  /** @internal Send one hook request and decode the decision. */
  async call(
    hookType: string,
    payload: unknown,
    provenance: string,
    sessionId: string,
    sessionHandle?: string,
  ): Promise<HookResult> {
    const version = sessionHandle ? MANAGED_SESSION_VERSION : VERSION;
    const response = await this.send(hookType, payload, provenance, sessionId, version, sessionHandle);
    const decision = decisionFromByte(response.decision);
    if (sessionHandle && decision === Decision.BLOCK &&
        response.sanitisedPayload.toString("utf8") === '{"session_error":"unavailable"}') {
      throw new SessionStateError("sidecar session state is unavailable; start a new agent run");
    }
    if (decision !== Decision.SANITISE) return decision;
    const result: SanitiseResult = {
      decision: Decision.SANITISE,
      sanitisedPayload: response.sanitisedPayload,
      sanitisedText: response.sanitisedPayload.length ? response.sanitisedPayload.toString("utf8") : null,
    };
    return result;
  }

  private send(
    hookType: string,
    payload: unknown,
    provenance: string,
    sessionId: string,
    version: number,
    sessionHandle?: string,
  ) {
    const context = {
      score: 0.0,
      signals: [],
      provenance,
      session_id: sessionId,
      hook_type: hookType,
      payload,
      state: null,
      session_handle: sessionHandle,
    };
    return this.transport.send(Buffer.from(JSON.stringify(context), "utf8"), version);
  }
}
