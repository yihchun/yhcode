import * as Schema from "effect/Schema";

export class T3MigrationError extends Schema.TaggedError<T3MigrationError>()("T3MigrationError", {
  reason: Schema.String,
}) {
  override get message() {
    return this.reason;
  }
}

export const T3ImportStatus = Schema.Struct({
  /** True when an upstream T3 Code userdata directory with a compatible `statev2.sqlite` is available to import. */
  available: Schema.Boolean,
  sourceStateDir: Schema.String,
  projectCount: Schema.Int,
  threadCount: Schema.Int,
  databaseBytes: Schema.Int,
  /** True when the current YHcode database already contains projects or threads. */
  targetHasData: Schema.Boolean,
  /** True when the server can restart itself (desktop app or background service) after staging the import. */
  canRestart: Schema.Boolean,
  importCommand: Schema.String,
  /** Why a detected T3 Code database cannot be imported by this YHcode build, if incompatible. */
  incompatibleReason: Schema.optionalKey(Schema.String),
  /** Why the last restart-based import failed, if any. */
  lastFailure: Schema.optionalKey(Schema.String),
  /** Request ID of the most recently applied restart-based import, if any. */
  lastAppliedRequestId: Schema.optionalKey(Schema.String),
});
export type T3ImportStatus = typeof T3ImportStatus.Type;

export const T3ImportInput = Schema.Struct({
  /** Allow replacing existing YHcode projects/threads. */
  overwrite: Schema.optionalKey(Schema.Boolean),
});
export type T3ImportInput = typeof T3ImportInput.Type;

export const T3ImportResult = Schema.Struct({
  restarting: Schema.Boolean,
  /** Request ID assigned to this staged restart-based import, echoed in `lastAppliedRequestId` after apply. */
  requestId: Schema.optionalKey(Schema.String),
  projectCount: Schema.Int,
  threadCount: Schema.Int,
  copiedItems: Schema.Array(Schema.String),
});
export type T3ImportResult = typeof T3ImportResult.Type;

export const T3ExportInput = Schema.Struct({
  /** Optional subfolder name under `<baseDir>/exports/`. Defaults to `t3code-export-<timestamp>`. */
  folderName: Schema.optionalKey(Schema.String),
});
export type T3ExportInput = typeof T3ExportInput.Type;

export const T3ExportResult = Schema.Struct({
  exportDir: Schema.String,
  projectCount: Schema.Int,
  threadCount: Schema.Int,
  migrationHead: Schema.optionalKey(Schema.Int),
  copiedItems: Schema.Array(Schema.String),
});
export type T3ExportResult = typeof T3ExportResult.Type;
