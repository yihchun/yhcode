import type { ThreadId } from "@t3tools/contracts/baseSchemas";
import { createContext } from "react";

/** The thread a feed shows. A collaborator's host signs that thread's files only for it. */
export const ShownThreadContext = createContext<ThreadId | null>(null);
