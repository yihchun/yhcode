import * as Effect from "effect/Effect";
import * as SqlClient from "effect/sql/SqlClient";

export default Effect.gen(function* () {
  const sql = yield* SqlClient.SqlClient;

  // Pinned peer links keep their addresses in `pinned_urls_json` and store `[]` in `urls_json`
  // so a downgraded server that ignores `key_pin_json` never sends link tokens in clear.
  yield* sql`ALTER TABLE peer_environment_links ADD COLUMN key_pin_json TEXT`;
  yield* sql`ALTER TABLE peer_environment_links ADD COLUMN pinned_urls_json TEXT`;
  yield* sql`ALTER TABLE peer_environment_links ADD COLUMN pin_key_secret_name TEXT`;

  // Durable 15-minute deadline from the first key-pin request sent with each pairing code.
  yield* sql`
    CREATE TABLE IF NOT EXISTS peer_link_code_deadlines (
      code_hash TEXT PRIMARY KEY,
      deadline_ms INTEGER NOT NULL
    )
  `;
});
