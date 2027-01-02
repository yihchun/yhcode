import * as Schema from "effect/Schema";

import { IsoDateTime, NonNegativeInt, ThreadId, TrimmedNonEmptyString } from "./baseSchemas.ts";
import { NAME_BREAKING_CHARACTER } from "./guestShare.ts";
import { RuntimeMode } from "./providerPolicy.ts";

/**
 * Named people the host shares individual threads with. Pure `read` is a real boundary; every
 * level from `read_fork` up lets the collaborator make agents run as the host's OS user, so those
 * levels are guardrails for trusted teammates, not isolation from a hostile one.
 */
export const COLLABORATOR_ACCESS_CAPABILITY = "collaborator-access-v1";

const COLLABORATOR_NAME_MAX_LENGTH = 60;
/** Participant badges a thread shell carries; the rest are counted in `participantOverflowCount`. */
export const THREAD_PARTICIPANT_BADGE_LIMIT = 8;

export const CollaboratorId = TrimmedNonEmptyString.check(
  Schema.isPattern(/^collab:[A-Za-z0-9-]+$/),
).pipe(Schema.brand("CollaboratorId"));
export type CollaboratorId = typeof CollaboratorId.Type;

export const CollaboratorAccessLevel = Schema.Literals([
  "read",
  "read_fork",
  "write_content",
  "write_full",
]);
export type CollaboratorAccessLevel = typeof CollaboratorAccessLevel.Type;
export const COLLABORATOR_ACCESS_LEVELS = CollaboratorAccessLevel.literals;

/** What the viewing principal may do on one thread, as sent on its shell. */
export const ThreadAccess = Schema.Literals(["owner", ...CollaboratorAccessLevel.literals]);
export type ThreadAccess = typeof ThreadAccess.Type;

const ACCESS_RANK: Record<ThreadAccess, number> = {
  read: 0,
  read_fork: 1,
  write_content: 2,
  write_full: 3,
  owner: 4,
};

/** Whether `access` reaches `minimum`; no access reaches nothing. */
export const threadAccessAtLeast = (
  access: ThreadAccess | undefined,
  minimum: ThreadAccess,
): boolean => access !== undefined && ACCESS_RANK[access] >= ACCESS_RANK[minimum];

export const canForkThread = (access: ThreadAccess | undefined) =>
  threadAccessAtLeast(access, "read_fork");
export const canWriteThreadContent = (access: ThreadAccess | undefined) =>
  threadAccessAtLeast(access, "write_content");
/** Settle, snooze, pin, archive, delete, rename and the rest of a thread's lifecycle. */
export const canManageThreadLifecycle = (access: ThreadAccess | undefined) =>
  threadAccessAtLeast(access, "write_full");

/**
 * The access a client acts on. Owner sessions never receive `threadAccess`; a collaborator
 * session that is missing it, or holds a level this build does not know, gets `read`.
 */
const isCollaboratorAccessLevel = Schema.is(CollaboratorAccessLevel);

export function effectiveThreadAccess(
  threadAccess: unknown,
  session: { readonly isCollaborator: boolean },
): ThreadAccess {
  if (!session.isCollaborator) return "owner";
  return isCollaboratorAccessLevel(threadAccess) ? threadAccess : "read";
}

/** Sidebar organization only: it never changes access or MCP fencing. */
export const ThreadCollaborationKind = Schema.Literals(["collaboration", "borrowed"]);
export type ThreadCollaborationKind = typeof ThreadCollaborationKind.Type;

export const ThreadMcpFence = Schema.Union([
  Schema.Struct({ kind: Schema.Literal("collaborator"), collaboratorId: CollaboratorId }),
  Schema.Struct({ kind: Schema.Literal("thread_subagents"), rootThreadId: ThreadId }),
]);
export type ThreadMcpFence = typeof ThreadMcpFence.Type;

export const ThreadCollaborationShare = Schema.Struct({
  collaboratorId: CollaboratorId,
  access: CollaboratorAccessLevel,
  grantedAt: IsoDateTime,
  updatedAt: IsoDateTime,
});
export type ThreadCollaborationShare = typeof ThreadCollaborationShare.Type;

export const ThreadCollaborationState = Schema.Struct({
  kind: ThreadCollaborationKind,
  createdByCollaboratorId: Schema.optionalKey(CollaboratorId),
  /** Sticky: unsharing and revoking leave it; only an owner's fresh-context run with no shares clears it. */
  mcpFence: Schema.optionalKey(ThreadMcpFence),
  shares: Schema.Array(ThreadCollaborationShare),
});
export type ThreadCollaborationState = typeof ThreadCollaborationState.Type;

export const CollaboratorName = TrimmedNonEmptyString.check(
  Schema.isMaxLength(COLLABORATOR_NAME_MAX_LENGTH),
  Schema.makeFilter((name) => !NAME_BREAKING_CHARACTER.test(name), {
    description: "a single line of text",
  }),
);

const INITIALS_PATTERN = /^[\p{Lu}\p{Lt}\p{Lo}\p{Nd}]{1,3}$/u;
const INITIAL_CHARACTER = /[\p{L}\p{Nd}]/u;

export const CollaboratorInitials = TrimmedNonEmptyString.check(Schema.isPattern(INITIALS_PATTERN));

/** Two initials from a display name, as Outlook shows them, or undefined when it has no letters. */
export function deriveCollaboratorInitials(name: string): string | undefined {
  const initials = name
    .trim()
    .split(/\s+/u)
    .flatMap((word) => {
      const initial = [...word].find((character) => INITIAL_CHARACTER.test(character));
      return initial === undefined ? [] : [initial.toUpperCase()];
    });
  const picked = (initials.length > 2 ? [initials[0]!, initials.at(-1)!] : initials).join("");
  return INITIALS_PATTERN.test(picked) ? picked : undefined;
}

const OwnerAttributionFields = {
  kind: Schema.Literal("owner"),
  name: TrimmedNonEmptyString,
  initials: TrimmedNonEmptyString,
};
const CollaboratorAttributionFields = {
  kind: Schema.Literal("collaborator"),
  collaboratorId: CollaboratorId,
  name: TrimmedNonEmptyString,
  initials: TrimmedNonEmptyString,
};

/** A person shown on a shared thread. Names and initials resolve live from the directory. */
export const ThreadParticipantBadge = Schema.Union([
  Schema.Struct(OwnerAttributionFields),
  Schema.Struct({
    ...CollaboratorAttributionFields,
    access: CollaboratorAccessLevel,
  }),
]);
export type ThreadParticipantBadge = typeof ThreadParticipantBadge.Type;

export const MessageAuthorVia = Schema.Literals(["client", "peer_link"]);
export type MessageAuthorVia = typeof MessageAuthorVia.Type;

/** Who sent or edited a prompt on a shared thread, snapshotted by the server at that moment. */
export const MessageAuthorAttribution = Schema.Union([
  Schema.Struct({ ...OwnerAttributionFields, via: MessageAuthorVia }),
  Schema.Struct({ ...CollaboratorAttributionFields, via: MessageAuthorVia }),
]);
export type MessageAuthorAttribution = typeof MessageAuthorAttribution.Type;

export const Collaborator = Schema.Struct({
  id: CollaboratorId,
  name: CollaboratorName,
  initials: CollaboratorInitials,
  defaultAccess: CollaboratorAccessLevel,
  runtimeModeCeiling: Schema.optionalKey(RuntimeMode),
  createdAt: IsoDateTime,
  updatedAt: IsoDateTime,
  revokedAt: Schema.optionalKey(IsoDateTime),
  activeSessionCount: Schema.optionalKey(NonNegativeInt),
});
export type Collaborator = typeof Collaborator.Type;

/** The principal a collaborator session acts as, as its own client sees it. */
export const CollaboratorSessionSummary = Schema.Struct({
  id: CollaboratorId,
  name: CollaboratorName,
  initials: CollaboratorInitials,
});
export type CollaboratorSessionSummary = typeof CollaboratorSessionSummary.Type;

export const CollaboratorsListInput = Schema.Struct({
  includeRevoked: Schema.optionalKey(Schema.Boolean),
});
export type CollaboratorsListInput = typeof CollaboratorsListInput.Type;

export const CollaboratorsListResult = Schema.Struct({
  collaborators: Schema.Array(Collaborator),
});
export type CollaboratorsListResult = typeof CollaboratorsListResult.Type;

export const CollaboratorCreateInput = Schema.Struct({
  name: CollaboratorName,
  /** Derived from `name` when absent. */
  initials: Schema.optionalKey(CollaboratorInitials),
  defaultAccess: CollaboratorAccessLevel,
  runtimeModeCeiling: Schema.optionalKey(RuntimeMode),
});
export type CollaboratorCreateInput = typeof CollaboratorCreateInput.Type;

export const CollaboratorUpdateInput = Schema.Struct({
  collaboratorId: CollaboratorId,
  name: Schema.optionalKey(CollaboratorName),
  initials: Schema.optionalKey(CollaboratorInitials),
  defaultAccess: Schema.optionalKey(CollaboratorAccessLevel),
  /** Null removes the ceiling. */
  runtimeModeCeiling: Schema.optionalKey(Schema.NullOr(RuntimeMode)),
});
export type CollaboratorUpdateInput = typeof CollaboratorUpdateInput.Type;

export const CollaboratorRevokeInput = Schema.Struct({ collaboratorId: CollaboratorId });
export type CollaboratorRevokeInput = typeof CollaboratorRevokeInput.Type;

export const CollaboratorMutationResult = Schema.Struct({ collaborator: Collaborator });
export type CollaboratorMutationResult = typeof CollaboratorMutationResult.Type;

/** The CLI's create. `enableSharing` first turns collaborator sharing on, as Settings > Labs does. */
export const CollaboratorCreateHttpInput = Schema.Struct({
  ...CollaboratorCreateInput.fields,
  enableSharing: Schema.optionalKey(Schema.Boolean),
});
export type CollaboratorCreateHttpInput = typeof CollaboratorCreateHttpInput.Type;

export const CollaboratorCreateHttpResult = Schema.Struct({
  collaborator: Collaborator,
  /** Present when this request turned collaborator sharing on. */
  sharingTurnedOn: Schema.optionalKey(Schema.Literal(true)),
});
export type CollaboratorCreateHttpResult = typeof CollaboratorCreateHttpResult.Type;

const COLLABORATOR_ERROR_MESSAGES = {
  disabled: "Collaborator sharing is off. Turn it on in Settings > Labs.",
  not_found: "That collaborator does not exist.",
  revoked: "That collaborator was revoked.",
  duplicate_name: "Another active collaborator already has that name.",
  invalid_initials: "Initials need one to three letters or digits.",
  persistence_failed: "Failed to save the collaborator.",
} as const;

export class CollaboratorError extends Schema.TaggedError<CollaboratorError>()(
  "CollaboratorError",
  {
    reason: Schema.Literals([
      "disabled",
      "not_found",
      "revoked",
      "duplicate_name",
      "invalid_initials",
      "persistence_failed",
    ]),
  },
) {
  override get message(): string {
    return COLLABORATOR_ERROR_MESSAGES[this.reason];
  }
}

export const ThreadSharesListInput = Schema.Struct({ threadId: ThreadId });
export type ThreadSharesListInput = typeof ThreadSharesListInput.Type;

export const ThreadShareSetInput = Schema.Struct({
  threadId: ThreadId,
  collaboratorId: CollaboratorId,
  access: CollaboratorAccessLevel,
});
export type ThreadShareSetInput = typeof ThreadShareSetInput.Type;

export const ThreadShareRemoveInput = Schema.Struct({
  threadId: ThreadId,
  collaboratorId: CollaboratorId,
});
export type ThreadShareRemoveInput = typeof ThreadShareRemoveInput.Type;

export const ThreadShareLeaveInput = Schema.Struct({ threadId: ThreadId });
export type ThreadShareLeaveInput = typeof ThreadShareLeaveInput.Type;

export const ThreadShareSetCollaborationKindInput = Schema.Struct({
  threadId: ThreadId,
  kind: ThreadCollaborationKind,
});
export type ThreadShareSetCollaborationKindInput = typeof ThreadShareSetCollaborationKindInput.Type;

/** A thread's collaboration after a change; null once it has none. */
export const ThreadSharesResult = Schema.Struct({
  threadId: ThreadId,
  collaboration: Schema.NullOr(ThreadCollaborationState),
});
export type ThreadSharesResult = typeof ThreadSharesResult.Type;

const THREAD_SHARE_ERROR_MESSAGES = {
  disabled: "Collaborator sharing is off. Turn it on in Settings > Labs.",
  thread_not_found: "That thread does not exist.",
  collaborator_not_found: "That collaborator does not exist.",
  collaborator_revoked: "That collaborator was revoked.",
  access_level_disabled: "That access level is turned off in Settings.",
  forbidden: "You cannot change sharing on this thread.",
  inherited_share:
    "This thread is shared through its parent thread. Leave the parent thread instead.",
  not_shared: "This thread is not shared with you.",
  captain:
    "A captain, a former one, or a thread a captain runs cannot be shared. It holds work from other threads.",
} as const;

export class ThreadShareError extends Schema.TaggedError<ThreadShareError>()("ThreadShareError", {
  reason: Schema.Literals([
    "disabled",
    "thread_not_found",
    "collaborator_not_found",
    "collaborator_revoked",
    "access_level_disabled",
    "forbidden",
    "inherited_share",
    "not_shared",
    "captain",
  ]),
  /** With `inherited_share`, the ancestor whose share grants this thread. */
  grantingThreadId: Schema.optionalKey(ThreadId),
}) {
  override get message(): string {
    return THREAD_SHARE_ERROR_MESSAGES[this.reason];
  }
}
