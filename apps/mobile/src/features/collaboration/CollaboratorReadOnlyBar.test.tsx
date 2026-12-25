import { CollaboratorId } from "@t3tools/contracts/collaborator";
import { EnvironmentId, ThreadId } from "@t3tools/contracts/baseSchemas";
import { act, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vite-plus/test";

const { Slot, state } = vi.hoisted(() => ({
  Slot: ({ children }: { children?: ReactNode }) => children,
  state: {
    viewer: null as string | null,
    forkLatest: vi.fn(),
    selectDetail: vi.fn(),
    alert: vi.fn(),
  },
}));

vi.mock("react-native", () => ({ View: Slot }));
vi.mock("expo-haptics", () => ({ selectionAsync: async () => {} }));
vi.mock("@effect/atom-react", () => ({ useAtomValue: () => state.viewer }));
vi.mock("../../state/collaborators", () => ({
  collaboratorEnvironment: { viewer: () => ({}) },
}));
vi.mock("../../state/threads", () => ({ threadEnvironment: { forkLatest: {} } }));
vi.mock("../../state/use-atom-command", () => ({ useAtomCommand: () => state.forkLatest }));
vi.mock("../layout/workspace/useSelectWorkspaceDetail", () => ({
  useSelectWorkspaceDetail: () => state.selectDetail,
}));
vi.mock("../threads/ReadOnlyComposerBar", () => ({ ReadOnlyComposerBar: Slot }));
vi.mock("../threads/threadForkNavigation", () => ({
  waitForThreadShell: async () => true,
  watchShownPage: () => () => true,
}));
vi.mock("../../lib/uuid", () => ({ uuidv4: () => "fork-target" }));
vi.mock("../../components/ui/AppText", () => ({ AppText: Slot }));
vi.mock("../../components/ui/AppSymbol", () => ({ SymbolView: () => null }));
vi.mock("../../components/ui/Dialog", () => ({ alert: state.alert }));
vi.mock("../../components/ui/Button", () => ({
  Button: (props: { label: string; disabled?: boolean; onPress: () => void }) => (
    <button disabled={props.disabled} onClick={props.onPress}>
      {props.label}
    </button>
  ),
}));

import {
  CollaboratorReadOnlyBar,
  useCollaboratorThreadCapabilities,
} from "./CollaboratorReadOnlyBar";
import { MessageAuthorLine } from "./MessageAuthorLine";

const environmentId = EnvironmentId.make("env-host");
const threadId = ThreadId.make("thread-shared");
const ana = CollaboratorId.make("collab:ana");

let container: HTMLDivElement;
let root: ReturnType<typeof createRoot>;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  container = document.createElement("div");
  root = createRoot(container);
  state.viewer = null;
  state.forkLatest.mockReset();
  state.selectDetail.mockReset();
  state.alert.mockReset();
});

afterEach(() => {
  act(() => root.unmount());
  vi.unstubAllGlobals();
});

function Capabilities(props: {
  readonly threadAccess?: "read" | "read_fork" | "write_content" | "write_full";
  readonly draft?: boolean;
}) {
  const capabilities = useCollaboratorThreadCapabilities(
    environmentId,
    props.threadAccess === undefined ? {} : { threadAccess: props.threadAccess },
    props.draft ?? false,
  );
  return <span>{capabilities === null ? "owner" : JSON.stringify(capabilities)}</span>;
}

describe("useCollaboratorThreadCapabilities", () => {
  it("never gates the owner or a collaborator's own draft", async () => {
    await act(() => root.render(<Capabilities threadAccess="read" />));
    expect(container.textContent).toBe("owner");
    state.viewer = ana;
    await act(() => root.render(<Capabilities draft />));
    expect(container.textContent).toBe("owner");
  });

  it("reads a collaborator's level, and fails closed to read without one", async () => {
    state.viewer = ana;
    await act(() => root.render(<Capabilities />));
    expect(JSON.parse(container.textContent!)).toMatchObject({ readOnly: true, canFork: false });
    await act(() => root.render(<Capabilities threadAccess="read_fork" />));
    expect(JSON.parse(container.textContent!)).toMatchObject({ readOnly: true, canFork: true });
    await act(() => root.render(<Capabilities threadAccess="write_content" />));
    expect(JSON.parse(container.textContent!)).toMatchObject({
      readOnly: false,
      canManageLifecycle: false,
    });
  });
});

describe("CollaboratorReadOnlyBar", () => {
  it("offers no Fork at Read only", async () => {
    await act(() =>
      root.render(
        <CollaboratorReadOnlyBar
          environmentId={environmentId}
          threadId={threadId}
          title="Ship it"
          canFork={false}
        />,
      ),
    );
    expect(container.textContent).toContain("Shared with you to read");
    expect(container.textContent).toContain("Ask its owner for more access to send messages.");
    expect(container.querySelector("button")).toBeNull();
  });

  it("forks the latest point at Read and fork and opens the new thread", async () => {
    state.forkLatest.mockResolvedValue({ _tag: "Success", value: undefined });
    await act(() =>
      root.render(
        <CollaboratorReadOnlyBar
          environmentId={environmentId}
          threadId={threadId}
          title="Ship it"
          canFork
        />,
      ),
    );
    expect(container.textContent).toContain("Fork it to continue in a thread of your own.");
    await act(async () => container.querySelector("button")!.click());
    expect(state.forkLatest).toHaveBeenCalledWith({
      environmentId,
      input: {
        sourceThreadId: threadId,
        targetThreadId: "fork-target",
        title: "Ship it fork",
        creationSource: "mobile",
      },
    });
    expect(state.selectDetail).toHaveBeenCalledWith({
      name: "Thread",
      params: { environmentId, threadId: "fork-target" },
    });
  });

  it("explains a failed fork and stays put", async () => {
    state.forkLatest.mockResolvedValue({ _tag: "Failure", cause: { reasons: [] } });
    await act(() =>
      root.render(
        <CollaboratorReadOnlyBar
          environmentId={environmentId}
          threadId={threadId}
          title="Ship it"
          canFork
        />,
      ),
    );
    await act(async () => container.querySelector("button")!.click());
    expect(state.alert).toHaveBeenCalledWith(
      "Could not fork the thread",
      "Reconnect and check the thread list before trying again.",
    );
    expect(state.selectDetail).not.toHaveBeenCalled();
  });
});

describe("MessageAuthorLine", () => {
  const anaAuthor = {
    kind: "collaborator" as const,
    collaboratorId: ana,
    name: "Ana",
    initials: "AN",
    via: "client" as const,
  };
  const ownerAuthor = {
    kind: "owner" as const,
    name: "Host",
    initials: "HO",
    via: "client" as const,
  };

  it("names someone else's prompt and says when an agent sent it or someone edited it", async () => {
    await act(() =>
      root.render(
        <MessageAuthorLine environmentId={environmentId} message={{ author: anaAuthor }} />,
      ),
    );
    expect(container.textContent).toBe("Ana");
    await act(() =>
      root.render(
        <MessageAuthorLine
          environmentId={environmentId}
          message={{ author: { ...anaAuthor, via: "peer_link" }, editedBy: ownerAuthor }}
        />,
      ),
    );
    expect(container.textContent).toBe("Ana via agent · edited by Host");
  });

  it("adds nothing to the viewer's own plain prompt, but says You when someone edited it", async () => {
    state.viewer = ana;
    await act(() =>
      root.render(
        <MessageAuthorLine environmentId={environmentId} message={{ author: anaAuthor }} />,
      ),
    );
    expect(container.textContent).toBe("");
    await act(() =>
      root.render(
        <MessageAuthorLine
          environmentId={environmentId}
          message={{ author: anaAuthor, editedBy: ownerAuthor }}
        />,
      ),
    );
    expect(container.textContent).toBe("You · edited by Host");
  });
});
