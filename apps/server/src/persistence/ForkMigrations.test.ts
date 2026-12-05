import { assert, it } from "@effect/vitest";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as SqlClient from "effect/sql/SqlClient";

import { hasPendingForkMigrations, runForkMigrations } from "./ForkMigrations.ts";
import { hasPendingMigrations, migrationManifest, runMigrations } from "./Migrations.ts";

const layer = it.layer(NodeSqliteClient.layer({ filename: ":memory:" }));
const integerHead = Math.max(...migrationManifest.map(([id]) => id));

const schemaObjects = Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;
  const rows = yield* sql<{ readonly name: string }>`
    SELECT name FROM sqlite_master WHERE type IN ('table', 'index') ORDER BY name
  `;
  return new Set(rows.map((row) => row.name));
});

const columns = (table: string) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const rows = yield* sql<{
      readonly name: string;
    }>`SELECT name FROM pragma_table_info(${table})`;
    return rows.map((row) => row.name);
  });

layer("fork:CollaboratorsAndThreadShares", (it) => {
  it.effect("adds collaborator tables and columns to an upgraded database, keeping its rows", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      yield* runMigrations({ toMigrationInclusive: integerHead });
      yield* sql`
        INSERT INTO peer_environment_links (
          environment_id, secret_name, label, urls_json, access, linked_at, expires_at
        ) VALUES (
          'box', 'secret-box', 'Box', '[]', 'auto',
          '2026-11-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z'
        )
      `;
      assert.isTrue(yield* hasPendingForkMigrations());

      assert.deepStrictEqual(yield* runForkMigrations(), [
        "fork:PeerLinkKeyPins",
        "fork:CollaboratorsAndThreadShares",
        "fork:CollaboratorSignOutGenerations",
        "fork:CollaboratorSignOutPending",
      ]);

      const objects = yield* schemaObjects;
      for (const name of [
        "collaborators",
        "collaborator_directory_state",
        "projection_thread_shares",
        "collaborator_visibility_watermarks",
        "attachment_uploads",
        "idx_collaborators_active_name",
        "idx_projection_thread_shares_collaborator",
        "idx_auth_sessions_collaborator",
      ]) {
        assert.isTrue(objects.has(name), name);
      }
      assert.include(yield* columns("auth_pairing_links"), "collaborator_id");
      assert.include(yield* columns("auth_pairing_links"), "collaborator_sign_out_generation");
      assert.include(yield* columns("collaborators"), "sign_out_generation");
      assert.include(yield* columns("auth_sessions"), "collaborator_id");
      assert.include(yield* columns("peer_environment_links"), "peer_collaborator_id");
      assert.deepStrictEqual(
        yield* sql`SELECT environment_id, peer_collaborator_id FROM peer_environment_links`,
        [{ environment_id: "box", peer_collaborator_id: null }],
      );
      assert.deepStrictEqual(
        yield* sql`SELECT singleton, version, sign_out_pending FROM collaborator_directory_state`,
        [{ singleton: 1, version: 0, sign_out_pending: 0 }],
      );

      assert.isFalse(yield* hasPendingMigrations());
      assert.deepStrictEqual(yield* runForkMigrations(), []);
    }),
  );
});

layer("collaborators table", (it) => {
  it.effect("refuses a second active collaborator with the same name, but not a revoked one", () =>
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      yield* runMigrations();
      const insert = (id: string, name: string, revokedAt: string | null) => sql`
        INSERT INTO collaborators (
          id, name, initials, default_access, created_at, updated_at, revoked_at
        ) VALUES (
          ${id}, ${name}, 'B', 'read', '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z',
          ${revokedAt}
        )
      `;
      yield* insert("collab:old", "Bob", "2026-12-02T00:00:00.000Z");
      yield* insert("collab:bob", "Bob", null);
      const duplicate = yield* Effect.exit(insert("collab:bob-2", " bob ", null));
      assert.isTrue(Exit.isFailure(duplicate));
    }),
  );
});

layer("fork:CollaboratorPairingLinksRefusedByOlderServers", (it) => {
  it.effect(
    "marks unspent collaborator codes so a server without collaborators cannot spend them",
    () =>
      Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient;
        yield* runMigrations();
        const insert = (id: string, collaboratorId: string | null) => sql`
        INSERT INTO auth_pairing_links (
          id, credential, method, scopes, subject, proof_key_thumbprint, collaborator_id,
          created_at, expires_at
        ) VALUES (
          ${id}, ${`code-${id}`}, 'one-time-token', '["environment:read"]', 'one-time-token',
          NULL, ${collaboratorId}, '2026-12-01T00:00:00.000Z', '2026-12-31T00:00:00.000Z'
        )
      `;
        yield* insert("owner", null);
        yield* insert("bob", "collab:bob");
        assert.isTrue(yield* hasPendingForkMigrations());
        assert.deepStrictEqual(yield* runForkMigrations(), [
          "fork:CollaboratorPairingLinksRefusedByOlderServers",
        ]);
        assert.deepStrictEqual(yield* runForkMigrations(), []);

        // The proof-key condition an older server spends a code under, with and without a key.
        for (const thumbprint of [null, "0Qq3x4yVhTqzKkzNvRrCq1oZQ3hB5vWQ6m0K8m0Wq9E"]) {
          const spendable = yield* sql<{ readonly id: string }>`
          SELECT id FROM auth_pairing_links
          WHERE proof_key_thumbprint IS NULL OR proof_key_thumbprint = ${thumbprint}
          ORDER BY id
        `;
          assert.deepStrictEqual(
            spendable.map((row) => row.id),
            ["owner"],
          );
        }
      }),
  );
});
