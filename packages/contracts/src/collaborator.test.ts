import { describe, expect, it } from "@effect/vitest";
import * as Exit from "effect/Exit";
import * as Schema from "effect/Schema";
import * as Struct from "effect/Struct";

import {
  AuthCollaboratorReadOnlyScopes,
  AuthCollaboratorWorkspaceScopes,
  AuthSettingsWriteScope,
  collaboratorMcpClientScopes,
  collaboratorPairingScopes,
  hasClientCapability,
  mcpClientScopes,
} from "./auth.ts";
import { EnvironmentId, ThreadId } from "./baseSchemas.ts";
import {
  canForkThread,
  canManageThreadLifecycle,
  canWriteThreadContent,
  COLLABORATOR_ACCESS_CAPABILITY,
  CollaboratorCreateInput,
  CollaboratorId,
  deriveCollaboratorInitials,
  effectiveThreadAccess,
  MessageAuthorAttribution,
  ThreadCollaborationState,
  threadAccessAtLeast,
} from "./collaborator.ts";
import {
  applyOrchestrationV2ThreadCollaboration,
  OrchestrationV2ShellStreamItem,
  OrchestrationV2ThreadShell,
  withMessageSenderNote,
} from "./orchestrationV2.ts";
import {
  COLLABORATOR_RPC_REQUIRED_SCOPES,
  clientRpcRequiredScopes,
} from "./clientRpcPermissions.ts";
import { COLLABORATOR_WS_METHODS, CollaboratorWsRpcGroup } from "./rpc.ts";
import { DEFAULT_SERVER_SETTINGS, ServerSettings, ServerSettingsPatch } from "./settings.ts";

const bob = CollaboratorId.make("collab:bob");
const carol = CollaboratorId.make("collab:carol");
const decodeServerSettings = Schema.decodeUnknownSync(ServerSettings);
const succeeds = (schema: Schema.Top, value: unknown) =>
  Exit.isSuccess(Schema.decodeUnknownExit(schema as Schema.Codec<unknown, unknown>)(value));

describe("collaborator contracts", () => {
  it("accepts only single-line names and short uppercase initials", () => {
    const input = { name: "Bob Smith", defaultAccess: "read" };
    expect(succeeds(CollaboratorCreateInput, input)).toBe(true);
    expect(succeeds(CollaboratorCreateInput, { ...input, initials: "BS" })).toBe(true);
    expect(succeeds(CollaboratorCreateInput, { ...input, initials: "李" })).toBe(true);
    for (const initials of ["bs", "ABCD", "B S", ""]) {
      expect(succeeds(CollaboratorCreateInput, { ...input, initials })).toBe(false);
    }
    for (const name of ["Bob\nSmith", "Bob‮Smith", "x".repeat(61), "  "]) {
      expect(succeeds(CollaboratorCreateInput, { ...input, name })).toBe(false);
    }
    expect(succeeds(CollaboratorCreateInput, { ...input, defaultAccess: "admin" })).toBe(false);
    expect(succeeds(CollaboratorId, "bob")).toBe(false);
  });

  it("derives Outlook-style initials and gives up on names without letters", () => {
    expect(deriveCollaboratorInitials("bob smith")).toBe("BS");
    expect(deriveCollaboratorInitials("Ana María de la Cruz")).toBe("AC");
    expect(deriveCollaboratorInitials("  prince ")).toBe("P");
    expect(deriveCollaboratorInitials("(Bob) [Smith]")).toBe("BS");
    expect(deriveCollaboratorInitials("李雷")).toBe("李");
    expect(deriveCollaboratorInitials("--- !!!")).toBeUndefined();
  });

  it("orders access levels with the owner above every collaborator level", () => {
    expect(threadAccessAtLeast(undefined, "read")).toBe(false);
    expect(threadAccessAtLeast("read", "read")).toBe(true);
    expect(canForkThread("read")).toBe(false);
    expect(canForkThread("read_fork")).toBe(true);
    expect(canWriteThreadContent("read_fork")).toBe(false);
    expect(canWriteThreadContent("write_content")).toBe(true);
    expect(canManageThreadLifecycle("write_content")).toBe(false);
    expect(canManageThreadLifecycle("write_full")).toBe(true);
    expect(canManageThreadLifecycle("owner")).toBe(true);
  });

  it("fails closed to read when a collaborator session lacks a known access level", () => {
    const collaborator = { isCollaborator: true };
    expect(effectiveThreadAccess(undefined, collaborator)).toBe("read");
    expect(effectiveThreadAccess("owner", collaborator)).toBe("read");
    expect(effectiveThreadAccess("write_everything", collaborator)).toBe("read");
    expect(effectiveThreadAccess("write_content", collaborator)).toBe("write_content");
    expect(effectiveThreadAccess(undefined, { isCollaborator: false })).toBe("owner");
  });

  it("requires a collaborator id on collaborator attributions only", () => {
    const base = { name: "Bob", initials: "B", via: "client" };
    expect(succeeds(MessageAuthorAttribution, { ...base, kind: "owner" })).toBe(true);
    expect(succeeds(MessageAuthorAttribution, { ...base, kind: "collaborator" })).toBe(false);
    expect(
      succeeds(MessageAuthorAttribution, { ...base, kind: "collaborator", collaboratorId: bob }),
    ).toBe(true);
  });
});

describe("collaborator auth helpers", () => {
  it("never gives a collaborator's agent settings:write, even at full access", () => {
    expect(mcpClientScopes("full-access")).toContain(AuthSettingsWriteScope);
    expect(collaboratorMcpClientScopes("full-access")).not.toContain(AuthSettingsWriteScope);
    expect(collaboratorMcpClientScopes("auto")).toEqual(mcpClientScopes("auto"));
  });

  it("narrows a pairing profile by requested scopes without widening it", () => {
    expect(collaboratorPairingScopes("workspace")).toEqual(AuthCollaboratorWorkspaceScopes);
    expect(collaboratorPairingScopes("read-only")).toEqual(AuthCollaboratorReadOnlyScopes);
    expect(AuthCollaboratorReadOnlyScopes).toEqual(["orchestration:read", "filesystem:read"]);
    expect(
      collaboratorPairingScopes("read-only", ["orchestration:read", "terminal:operate"]),
    ).toEqual(["orchestration:read"]);
    for (const scope of collaboratorPairingScopes("workspace")) {
      expect(scope.startsWith("access:") || scope.startsWith("relay:")).toBe(false);
      expect([AuthSettingsWriteScope, "providers:manage", "environment:maintain"]).not.toContain(
        scope,
      );
    }
  });

  it("reads a capability from a comma-separated list", () => {
    expect(hasClientCapability(undefined, COLLABORATOR_ACCESS_CAPABILITY)).toBe(false);
    expect(hasClientCapability("a, collaborator-access-v1", COLLABORATOR_ACCESS_CAPABILITY)).toBe(
      true,
    );
    expect(hasClientCapability("collaborator-access-v10", COLLABORATOR_ACCESS_CAPABILITY)).toBe(
      false,
    );
  });
});

describe("collaborator RPCs", () => {
  it("declares a scope for every method, with access:write to hand out access", () => {
    const queries: ReadonlyArray<string> = [
      COLLABORATOR_WS_METHODS.collaboratorsList,
      COLLABORATOR_WS_METHODS.threadSharesList,
    ];
    for (const method of Object.values(COLLABORATOR_WS_METHODS)) {
      expect(CollaboratorWsRpcGroup.requests.has(method)).toBe(true);
      // A client-guarded method is denied outside the command boundary, which queries never cross.
      expect(clientRpcRequiredScopes(method, undefined)).toEqual(
        queries.includes(method) ? [] : [COLLABORATOR_RPC_REQUIRED_SCOPES[method]],
      );
    }
    for (const method of [
      COLLABORATOR_WS_METHODS.collaboratorsCreate,
      COLLABORATOR_WS_METHODS.collaboratorsRevoke,
      COLLABORATOR_WS_METHODS.threadSharesSet,
      COLLABORATOR_WS_METHODS.threadSharesRemove,
    ]) {
      expect(COLLABORATOR_RPC_REQUIRED_SCOPES[method]).toBe("access:write");
    }
    expect(COLLABORATOR_RPC_REQUIRED_SCOPES[COLLABORATOR_WS_METHODS.threadSharesLeave]).toBe(
      "orchestration:read",
    );
  });

  it("refuses a share at an access level this build does not know", () => {
    const set = CollaboratorWsRpcGroup.requests.get(COLLABORATOR_WS_METHODS.threadSharesSet);
    if (set === undefined) throw new Error("threadShares.set is not registered");
    const input = { threadId: "t", collaboratorId: bob };
    expect(succeeds(set.payloadSchema, { ...input, access: "write_content" })).toBe(true);
    expect(succeeds(set.payloadSchema, { ...input, access: "owner" })).toBe(false);
  });
});

describe("collaborator settings", () => {
  it("keeps sharing off with every Share dialog level enabled by default", () => {
    expect(DEFAULT_SERVER_SETTINGS.collaboratorSharingEnabled).toBe(false);
    expect(DEFAULT_SERVER_SETTINGS.enabledShareAccessLevels).toEqual([
      "read",
      "read_fork",
      "write_content",
      "write_full",
    ]);
    expect(DEFAULT_SERVER_SETTINGS.ownerDisplayName).toBeNull();
    expect(succeeds(ServerSettingsPatch, { enabledShareAccessLevels: [] })).toBe(false);
    expect(succeeds(ServerSettingsPatch, { ownerInitials: "abc" })).toBe(false);
    expect(succeeds(ServerSettingsPatch, { ownerInitials: null })).toBe(true);
  });

  it("still reads a settings file saved with the removed relayed Peer Links switch", () => {
    const settings = decodeServerSettings({
      collaboratorSharingEnabled: true,
      collaboratorRelayedPeerLinksEnabled: true,
    });
    expect(settings.collaboratorSharingEnabled).toBe(true);
    expect(settings).not.toHaveProperty("collaboratorRelayedPeerLinksEnabled");
  });
});

describe("thread collaboration wire shapes", () => {
  const collaboration = {
    kind: "borrowed",
    createdByCollaboratorId: bob,
    mcpFence: { kind: "collaborator", collaboratorId: bob },
    shares: [
      {
        collaboratorId: bob,
        access: "write_full",
        grantedAt: "2026-12-01T00:00:00.000Z",
        updatedAt: "2026-12-01T00:00:00.000Z",
      },
    ],
  } satisfies ThreadCollaborationState;

  it("adds no bytes to a private thread's shell", () => {
    const wireFields = OrchestrationV2ThreadShell.mapFields(
      Struct.pick([
        "collaborationKind",
        "createdByCollaboratorId",
        "threadAccess",
        "participants",
        "participantOverflowCount",
      ]),
    );
    const codec = Schema.toCodecJson(wireFields);
    expect(Schema.encodeSync(codec)({})).toEqual({});
    const shared = {
      collaborationKind: "collaboration",
      threadAccess: "read",
      participants: [
        { kind: "owner", name: "Host", initials: "H" },
        {
          kind: "collaborator",
          collaboratorId: carol,
          name: "Carol",
          initials: "C",
          access: "read",
        },
      ],
      participantOverflowCount: 0,
    } as const;
    expect(Schema.decodeSync(codec)(Schema.encodeSync(codec)(shared))).toEqual(shared);
    const crowd = Array.from({ length: 9 }, () => shared.participants[0]);
    expect(succeeds(codec, { participants: crowd })).toBe(false);
  });

  it("replaces and removes a thread's collaboration without touching anything else", () => {
    const thread = { id: "t", title: "x" } as unknown as Parameters<
      typeof applyOrchestrationV2ThreadCollaboration
    >[0];
    const shared = applyOrchestrationV2ThreadCollaboration(thread, { collaboration });
    expect(shared).toEqual({ id: "t", title: "x", collaboration });
    const unshared = applyOrchestrationV2ThreadCollaboration(shared, { collaboration: null });
    expect(unshared).toEqual({ id: "t", title: "x" });
    expect("collaboration" in unshared).toBe(false);
  });

  it("decodes directory updates without a sequence and visibility deltas with one", () => {
    const decode = Schema.decodeUnknownExit(OrchestrationV2ShellStreamItem);
    expect(
      Exit.isSuccess(
        decode({ kind: "directory.updated", directoryVersion: 3, updatedThreads: [] }),
      ),
    ).toBe(true);
    const delta = {
      kind: "visibility.delta",
      upsertProjects: [],
      upsertThreads: [],
      removeThreadIds: [ThreadId.make("t")],
      removeProjectIds: [],
    };
    expect(Exit.isSuccess(decode({ ...delta, sequence: 7 }))).toBe(true);
    expect(Exit.isSuccess(decode(delta))).toBe(false);
  });
});

describe("withMessageSenderNote for collaborators", () => {
  const owner = { kind: "owner", name: "Host", initials: "H", via: "client" } as const;
  const bobAuthor = {
    kind: "collaborator",
    collaboratorId: bob,
    name: "Bob",
    initials: "B",
    via: "client",
  } as const;
  const carolEditor = { ...bobAuthor, collaboratorId: carol, name: "Carol", initials: "C" };
  const typed = { createdBy: "user", creationSource: "web" } as const;

  it.each([
    [
      { ...typed, author: bobAuthor },
      'collaborator "Bob", a person the user shared this thread with, sent this message, not the user.',
    ],
    [
      { ...typed, author: owner, editedBy: carolEditor },
      'the user sent this message and collaborator "Carol" edited it',
    ],
    [
      { ...typed, author: bobAuthor, editedBy: carolEditor },
      'collaborator "Bob" sent this message and collaborator "Carol" edited it',
    ],
    [
      {
        createdBy: "agent",
        creationSource: "mcp",
        author: { ...bobAuthor, via: "peer_link" },
        linkedSender: {
          environmentId: EnvironmentId.make("e"),
          threadId: ThreadId.make("r"),
          title: "x",
        },
      },
      'the agent in YHcode thread "r" on linked environment "e", acting for collaborator "Bob"',
    ],
  ] as const)("names the collaborator behind %j", (message, expected) => {
    const noted = withMessageSenderNote(message, "Hi");
    expect(noted).toContain(expected);
    expect(noted.endsWith("]\n\nHi")).toBe(true);
  });

  it("adds nothing for owner prompts, self-edits or leading commands", () => {
    expect(withMessageSenderNote({ ...typed, author: owner }, "Hi")).toBe("Hi");
    expect(withMessageSenderNote({ ...typed, author: owner, editedBy: owner }, "Hi")).toBe("Hi");
    expect(withMessageSenderNote({ ...typed, author: bobAuthor, editedBy: bobAuthor }, "Hi")).toBe(
      withMessageSenderNote({ ...typed, author: bobAuthor }, "Hi"),
    );
    expect(withMessageSenderNote({ ...typed, author: bobAuthor }, "/review")).toBe("/review");
  });
});
