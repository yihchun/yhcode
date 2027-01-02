import type {
  CollaboratorAccessLevel,
  CollaboratorId,
  MessageAuthorAttribution,
  ThreadCollaborationState,
} from "@t3tools/contracts/collaborator";
import type { MessageId } from "@t3tools/contracts/baseSchemas";
import type {
  OrchestrationV2AppThread,
  OrchestrationV2DomainEvent,
} from "@t3tools/contracts/orchestrationV2";
import * as DateTime from "effect/DateTime";

type Collaboration = ThreadCollaborationState | undefined;

/** A state with nothing left to say is dropped, so the thread goes back to sending no bytes. */
const settled = (collaboration: ThreadCollaborationState): ThreadCollaborationState | null =>
  collaboration.shares.length === 0 &&
  collaboration.mcpFence === undefined &&
  collaboration.createdByCollaboratorId === undefined
    ? null
    : collaboration;

/**
 * A borrowed thread stays fenced to its one collaborator. Any other share makes the thread
 * multi-party, fenced to itself and its subagents; that fence never narrows again.
 */
export function withShare(
  thread: Pick<OrchestrationV2AppThread, "id"> & { readonly collaboration?: Collaboration },
  collaboratorId: CollaboratorId,
  access: CollaboratorAccessLevel,
  now: DateTime.Utc,
): ThreadCollaborationState {
  const current = thread.collaboration;
  const at = DateTime.formatIso(now);
  const existing = current?.shares.find((share) => share.collaboratorId === collaboratorId);
  const shares = [
    ...(current?.shares.filter((share) => share.collaboratorId !== collaboratorId) ?? []),
    { collaboratorId, access, grantedAt: existing?.grantedAt ?? at, updatedAt: at },
  ];
  const borrowedBy = current?.createdByCollaboratorId;
  const soleBorrower =
    current?.mcpFence?.kind !== "thread_subagents" &&
    borrowedBy !== undefined &&
    shares.every((share) => share.collaboratorId === borrowedBy);
  return {
    kind: current?.kind ?? "collaboration",
    ...(borrowedBy === undefined ? {} : { createdByCollaboratorId: borrowedBy }),
    mcpFence: soleBorrower
      ? { kind: "collaborator", collaboratorId: borrowedBy }
      : { kind: "thread_subagents", rootThreadId: thread.id },
    shares,
  };
}

/** Unsharing leaves the fence: the agent's context still holds what the collaborator saw. */
export function withoutShare(
  collaboration: ThreadCollaborationState,
  collaboratorId: CollaboratorId,
): ThreadCollaborationState | null {
  return settled({
    ...collaboration,
    shares: collaboration.shares.filter((share) => share.collaboratorId !== collaboratorId),
  });
}

/** A thread a collaborator creates or forks: theirs alone besides the owner, and fenced to them. */
export function borrowedBy(
  collaboratorId: CollaboratorId,
  now: DateTime.Utc,
): ThreadCollaborationState {
  const at = DateTime.formatIso(now);
  return {
    kind: "borrowed",
    createdByCollaboratorId: collaboratorId,
    mcpFence: { kind: "collaborator", collaboratorId },
    shares: [{ collaboratorId, access: "write_full", grantedAt: at, updatedAt: at }],
  };
}

/** An owner's fork keeps none of the source's people, only its fence: the history comes along. */
export function ownerForkCollaboration(source: Collaboration): ThreadCollaborationState | null {
  return source?.mcpFence === undefined
    ? null
    : { kind: source.kind, mcpFence: source.mcpFence, shares: [] };
}

/**
 * An owner's fresh-context run, once nobody is shared, drops the fence. Returns the next state,
 * or undefined when the run leaves it as it is.
 */
export function releasedFence(
  collaboration: Collaboration,
  byCollaborator: boolean,
): ThreadCollaborationState | null | undefined {
  if (collaboration?.mcpFence === undefined || collaboration.shares.length > 0) return undefined;
  if (byCollaborator) return undefined;
  const { mcpFence: _released, ...rest } = collaboration;
  return settled(rest);
}

/**
 * A thread that is or was a captain, or was forked from one. Its history and its agent's context
 * hold what the owner's private threads were asked and answered, so it is never shared.
 */
export const holdsCaptainHistory = (
  thread: Pick<OrchestrationV2AppThread, "captain" | "captainEndedAt">,
): boolean => thread.captain != null || thread.captainEndedAt != null;

/**
 * Why this thread cannot run the owner's other threads, or nothing. The fence outlives the shares,
 * since the agent's context still holds what collaborators wrote.
 */
export const captainRefusal = (collaboration: Collaboration): string | undefined =>
  (collaboration?.shares.length ?? 0) > 0
    ? "A thread shared with collaborators cannot be a captain."
    : collaboration?.mcpFence !== undefined
      ? "This thread was shared with collaborators. Start a fresh session in it before making it a captain."
      : undefined;

/**
 * Why a captain cannot run this thread, or nothing. Its agent holds what collaborators wrote, and
 * what the captain sends it would reach them.
 */
export const takeoverRefusal = (collaboration: Collaboration): string | undefined =>
  (collaboration?.shares.length ?? 0) > 0
    ? "A captain cannot run a thread shared with collaborators."
    : collaboration?.mcpFence !== undefined
      ? "This thread was shared with collaborators. Start a fresh session in it before moving it to a captain."
      : undefined;

/** The share that grants `collaboratorId` on this thread, if it is its own. */
export const directShare = (collaboration: Collaboration, collaboratorId: CollaboratorId) =>
  collaboration?.shares.find((share) => share.collaboratorId === collaboratorId);

const sameAuthor = (left: MessageAuthorAttribution, right: MessageAuthorAttribution) =>
  left.kind === right.kind &&
  (left.kind === "owner" ||
    (right.kind === "collaborator" && left.collaboratorId === right.collaboratorId));

/** Stamps a prompt's attribution on its message and timeline rows. */
export function stampAuthor(
  events: ReadonlyArray<OrchestrationV2DomainEvent>,
  messageId: MessageId,
  attribution: {
    readonly author?: MessageAuthorAttribution | undefined;
    readonly editedBy?: MessageAuthorAttribution | undefined;
  },
): ReadonlyArray<OrchestrationV2DomainEvent> {
  const fields = {
    ...(attribution.author === undefined ? {} : { author: attribution.author }),
    ...(attribution.editedBy === undefined ? {} : { editedBy: attribution.editedBy }),
  };
  if (fields.author === undefined && fields.editedBy === undefined) return events;
  return events.map((event) =>
    event.type === "message.updated" && event.payload.id === messageId
      ? { ...event, payload: { ...event.payload, ...fields } }
      : event.type === "turn-item.updated" &&
          event.payload.type === "user_message" &&
          event.payload.messageId === messageId
        ? { ...event, payload: { ...event.payload, ...fields } }
        : event,
  );
}

/** A queued edit keeps who sent the prompt and records the editor when that is someone else. */
export function stampEditor(
  events: ReadonlyArray<OrchestrationV2DomainEvent>,
  editor: MessageAuthorAttribution,
): ReadonlyArray<OrchestrationV2DomainEvent> {
  const edited = (author: MessageAuthorAttribution | undefined) =>
    author !== undefined && sameAuthor(author, editor) ? {} : { editedBy: editor };
  return events.map((event) =>
    event.type === "message.updated" && event.payload.role === "user"
      ? { ...event, payload: { ...event.payload, ...edited(event.payload.author) } }
      : event.type === "turn-item.updated" && event.payload.type === "user_message"
        ? { ...event, payload: { ...event.payload, ...edited(event.payload.author) } }
        : event,
  );
}

/** A prompt a collaborator wrote or edited keeps the fence through a fresh start. */
export const collaboratorTouched = (message: {
  readonly author?: MessageAuthorAttribution | undefined;
  readonly editedBy?: MessageAuthorAttribution | undefined;
}) => message.author?.kind === "collaborator" || message.editedBy?.kind === "collaborator";
