import type { CollaboratorId } from "@t3tools/contracts/collaborator";
import type { ThreadId } from "@t3tools/contracts/baseSchemas";
import * as Context from "effect/Context";

/** Who a command or read acts for, as the access rules see it. */
export type ThreadAccessActor =
  /** Server-internal fibers: launch preparation, the effect worker, the scheduler. */
  | { readonly kind: "system" }
  /** The host, through its own clients, CLI or MCP. */
  | { readonly kind: "owner" }
  | {
      readonly kind: "collaborator";
      readonly collaboratorId: CollaboratorId;
      /** `local_agent` is a fenced agent here acting for the collaborator; it never stamps `author`. */
      readonly via: "client" | "peer_link" | "local_agent";
    }
  /** An agent inside a shared thread, kept to that thread and its subagents. */
  | { readonly kind: "fenced_thread"; readonly rootThreadId: ThreadId };

/**
 * Transport ingress binds this explicitly. The `system` default keeps internal follow-ups, which
 * never pass ingress rules, from inheriting a caller they do not act for.
 * @public
 */
export const CommandAccessActor = Context.Reference<ThreadAccessActor>(
  "t3/collaboration/CommandAccessActor",
  { defaultValue: () => ({ kind: "system" as const }) },
);
