// oxlint-disable effecttsgo/node-builtin-import -- resolves real paths with Node fs and path.
import * as NodeFSP from "node:fs/promises";
import * as NodePath from "node:path";

/** Both must be real paths. */
export const isSameOrInsideReal = (root: string, child: string) => {
  const relative = NodePath.relative(root, child);
  return (
    relative !== ".." && !relative.startsWith(`..${NodePath.sep}`) && !NodePath.isAbsolute(relative)
  );
};

interface Identity {
  readonly dev: number;
  readonly ino: number;
}

/**
 * Whether `target` still resolves inside `confineTo` to the entry a confined read used. A check
 * binds only the last component (`O_NOFOLLOW`); a parent folder swapped for a link around the
 * use shows up here as a path outside, or as another entry at the same path.
 */
export const stillConfinedTo = async (
  confineTo: string,
  target: string,
  used: Identity,
  realpath: (target: string) => Promise<string> = NodeFSP.realpath,
) => {
  const real = await realpath(target).catch(() => undefined);
  if (real === undefined || !isSameOrInsideReal(confineTo, real)) return false;
  const current = await NodeFSP.lstat(real).catch(() => undefined);
  return current !== undefined && current.dev === used.dev && current.ino === used.ino;
};
