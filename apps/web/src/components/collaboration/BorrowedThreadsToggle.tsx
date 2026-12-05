import { useAtomValue } from "@effect/atom-react";
import { useGT } from "gt-react";
import { EyeIcon, EyeOffIcon } from "lucide-react";

import {
  hideBorrowedThreadsAtom,
  ownsCollaboratorSharingAtom,
  setHideBorrowedThreads,
} from "~/state/collaborators";
import { environmentThreadShells } from "~/state/threads";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";

/**
 * The owner's Show/Hide Borrowed control: threads collaborators started from forks of yours.
 * Absent until sharing is on and something is borrowed, so the sidebar is otherwise unchanged.
 */
export function BorrowedThreadsToggle() {
  const owns = useAtomValue(ownsCollaboratorSharingAtom);
  return owns ? <BorrowedThreadsToggleButton /> : null;
}

function BorrowedThreadsToggleButton() {
  const gt = useGT();
  const count = useAtomValue(environmentThreadShells.borrowedThreadCountAtom);
  const hidden = useAtomValue(hideBorrowedThreadsAtom);
  if (count === 0) return null;
  return (
    <div className="flex px-2 pt-1">
      <Button
        size="xs"
        variant="ghost"
        aria-pressed={hidden}
        data-testid="borrowed-threads-toggle"
        onClick={() => setHideBorrowedThreads(!hidden)}
      >
        {hidden ? <EyeIcon /> : <EyeOffIcon />}
        {hidden ? gt`Show borrowed` : gt`Hide borrowed`}
        {hidden ? <Badge size="sm">{count}</Badge> : null}
      </Button>
    </div>
  );
}
