import {
  type CollaboratorViewer,
  collaboratorAccessLabel,
  visibleParticipantsForViewer,
} from "@t3tools/client-runtime/collaboration";
import { useAtomValue } from "@effect/atom-react";
import type { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import type { ScopedThreadRef } from "@t3tools/contracts/environment";
import type {
  ThreadCollaborationKind,
  ThreadParticipantBadge,
} from "@t3tools/contracts/collaborator";

import { part, plural, useGT, useMessages } from "gt-react";

import { cn } from "~/lib/utils";
import { collaboratorEnvironment } from "~/state/collaborators";
import { useThreadShell } from "~/state/entities";
import { SharedTooltipTrigger } from "../ui/shared-tooltip";

interface PillThread {
  readonly participants?: ReadonlyArray<ThreadParticipantBadge> | undefined;
  readonly participantOverflowCount?: number | undefined;
  readonly collaborationKind?: ThreadCollaborationKind | undefined;
}

/** One person as Outlook shows them: their initials in a circle, the full name on hover. */
export function InitialsPill({
  initials,
  label,
  borrowed = false,
  className,
}: {
  readonly initials: string;
  readonly label: string;
  /** A borrowed thread's pills read quieter, so collaboration threads stand out. */
  readonly borrowed?: boolean;
  readonly className?: string;
}) {
  // One shared tooltip serves every pill, so long thread lists stay cheap.
  return (
    <SharedTooltipTrigger
      label={label}
      render={
        <span
          role="img"
          aria-label={label}
          className={cn(
            "inline-flex size-5 shrink-0 select-none items-center justify-center rounded-full bg-accent font-medium text-3xs text-accent-foreground leading-none ring-2 ring-background",
            borrowed &&
              "border border-dashed border-muted-foreground/60 bg-transparent text-muted-foreground",
            className,
          )}
        />
      }
    >
      {initials}
    </SharedTooltipTrigger>
  );
}

function participantLabel(
  participant: ThreadParticipantBadge,
  ownerLabel: string,
  accessLabel: (participant: Extract<ThreadParticipantBadge, { kind: "collaborator" }>) => string,
) {
  return participant.kind === "owner"
    ? `${participant.name} (${ownerLabel})`
    : `${participant.name} (${accessLabel(participant)})`;
}

/**
 * The other people on a shared thread. Private threads carry no participants, so this renders
 * nothing there and owners who never share see no change.
 */
export function ThreadParticipantPills({
  thread,
  viewer,
  className,
}: {
  readonly thread: PillThread;
  readonly viewer: CollaboratorViewer;
  readonly className?: string | undefined;
}) {
  const gt = useGT();
  const m = useMessages();
  const { shown, overflow } = visibleParticipantsForViewer(thread, viewer);
  if (shown.length === 0) return null;
  const borrowed = thread.collaborationKind === "borrowed";
  const ownerLabel = gt({ context: "the person who owns this machine" })`owner`;
  return (
    <span
      data-testid="thread-participant-pills"
      className={cn("inline-flex shrink-0 items-center -space-x-1", className)}
    >
      {shown.map((participant) => (
        <InitialsPill
          key={participant.kind === "owner" ? "owner" : participant.collaboratorId}
          initials={participant.initials}
          label={participantLabel(participant, ownerLabel, (collaborator) =>
            collaboratorAccessLabel(collaborator.access, m),
          )}
          borrowed={borrowed}
        />
      ))}
      {overflow > 0 ? (
        <InitialsPill
          initials={`+${overflow}`}
          label={gt`${plural(
            { count: overflow },
            {
              one: part`${{ count: overflow }} more person`,
              other: part`${{ count: overflow }} more people`,
            },
          )}`}
          borrowed={borrowed}
        />
      ) : null}
    </span>
  );
}

/**
 * Pills for a thread row or header. Render it only for threads that carry participants, so
 * private threads add no subscription.
 */
export function SharedThreadPills({
  thread,
  className,
}: {
  readonly thread: PillThread & { readonly environmentId: EnvironmentId };
  readonly className?: string | undefined;
}) {
  const viewer = useAtomValue(collaboratorEnvironment.viewer(thread.environmentId));
  return <ThreadParticipantPills thread={thread} viewer={viewer} className={className} />;
}

/** The chat header's pills, for the open thread. */
export function ThreadHeaderPills({ threadRef }: { readonly threadRef: ScopedThreadRef }) {
  const thread = useThreadShell(threadRef);
  if (thread?.participants === undefined) return null;
  return <SharedThreadPills thread={thread} className="ms-2" />;
}
