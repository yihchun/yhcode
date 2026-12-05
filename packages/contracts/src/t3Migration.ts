import * as Schema from "effect/Schema";

export class T3MigrationError extends Schema.TaggedError<T3MigrationError>()("T3MigrationError", {
  reason: Schema.String,
}) {
  override get message() {
    return this.reason;
  }
}

export const T3ImportStatus = Schema.Struct({
  /** True when an upstream T3 Code userdata directory with `statev2.sqlite` is available to import. */
  available: Schema.Boolean,
  sourceStateDir: Schema.String,
  projectCount: Schema.Int,
  threadCount: Schema.Int,
  databaseBytes: Schema.Int,
  /** True when the server can restart itself (desktop app or background service) after staging the import. */
  canRestart: Schema.Boolean,
  importCommand: Schema.String,
  /** Why the last restart-based import failed, if any. */
  lastFailure: Schema.optionalKey(Schema.String),
});
export type T3ImportStatus = typeof T3ImportStatus.Type;

export const T3ImportInput = Schema.Struct({
  /** Allow replacing existing YHcode projects/threads. */
  overwrite: Schema.optionalKey(Schema.Boolean),
});
export type T3ImportInput = typeof T3ImportInput.Type;

export const T3ImportResult = Schema.Struct({
  restarting: Schema.Boolean,
  projectCount: Schema.Int,
  threadCount: Schema.Int,
  copiedItems: Schema.Array(Schema.String),
});
export type T3ImportResult = typeof T3ImportResult.Type;

export const T3ExportInput = Schema.Struct({
  /** Optional empty or non-existent directory outside `~/.t3`. Defaults to `<baseDir>/exports/t3code-export-<timestamp>`. */
  destinationDir: Schema.optionalKey(Schema.String),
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
