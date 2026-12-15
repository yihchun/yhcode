// oxlint-disable effecttsgo/node-builtin-import -- the probe under test speaks raw node:http, so the test serves a real truncated response.
import * as NodeCrypto from "node:crypto";
import * as NodeFSP from "node:fs/promises";
import * as NodeHttp from "node:http";
import type * as NodeNet from "node:net";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";

import { assert, it } from "@effect/vitest";
import { computeCertPin } from "@t3tools/shared/keyPin";
import { generateSelfSignedTlsIdentity } from "@t3tools/shared/selfSignedCert";

import { keepsRunningServer, probe, readRemoteTlsPins } from "./sshHelper.ts";

const runtime = (fields: Record<string, unknown>) =>
  JSON.stringify({ version: 1, pid: 42, port: 3773, ...fields });

it("keeps a same-or-newer server and replaces an older or unidentified one", () => {
  assert.isTrue(keepsRunningServer(runtime({ serverVersion: "0.1.6" }), 42, "0.1.6"));
  assert.isTrue(
    keepsRunningServer(runtime({ serverVersion: "0.1.7-nightly.20261102.4080" }), 42, "0.1.6"),
  );
  assert.isFalse(
    keepsRunningServer(runtime({ serverVersion: "0.1.7-nightly.20261102.4080" }), 42, "0.1.7"),
  );
  assert.isFalse(keepsRunningServer(runtime({ serverVersion: "0.1.5" }), 42, "0.1.6"));
  assert.isFalse(keepsRunningServer(runtime({ serverVersion: "0.1.6" }), 7, "0.1.6"));
  assert.isFalse(keepsRunningServer(runtime({}), 42, "0.1.6"));
  assert.isFalse(keepsRunningServer(runtime({ serverVersion: "latest" }), 42, "0.1.6"));
  assert.isFalse(keepsRunningServer("", 42, "0.1.6"));
});

it("treats a response cut off mid-body as not ready", async () => {
  const server = NodeHttp.createServer((_request, response) => {
    response.writeHead(200);
    response.write("partial", () => response.socket?.destroy());
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const { port } = server.address() as NodeNet.AddressInfo;
    assert.strictEqual(await probe(port, 500), "not-ready");
  } finally {
    server.close();
  }
});

it("readRemoteTlsPins returns verified pins matching server-runtime tlsAlgorithms", async () => {
  const baseDir = await NodeFSP.mkdtemp(NodePath.join(NodeOS.tmpdir(), "t3-ssh-helper-pins-"));
  try {
    const userdataDir = NodePath.join(baseDir, "userdata");
    const secretsDir = NodePath.join(userdataDir, "secrets");
    await NodeFSP.mkdir(secretsDir, { recursive: true });
    await NodeFSP.writeFile(NodePath.join(userdataDir, "environment-id"), "env-ssh-helper-1\n");

    const p256Cert = generateSelfSignedTlsIdentity("p256");
    await NodeFSP.writeFile(
      NodePath.join(secretsDir, "tls-identity-p256.bin"),
      JSON.stringify({
        v: 1,
        alg: "p256",
        privateKeyDerBase64: Buffer.from(p256Cert.privateKeyDer).toString("base64"),
        certDerBase64: Buffer.from(p256Cert.certDer).toString("base64"),
      }),
    );
    await NodeFSP.writeFile(
      NodePath.join(userdataDir, "server-runtime.json"),
      JSON.stringify({
        version: 1,
        pid: process.pid,
        port: 3773,
        origin: "http://127.0.0.1:3773",
        startedAt: "2026-01-01T00:00:00.000Z",
        tlsAlgorithms: ["p256"],
      }),
    );

    const parsed = await readRemoteTlsPins(baseDir);
    assert.deepStrictEqual(parsed, {
      environmentId: "env-ssh-helper-1",
      pins: [{ alg: "p256", pin: computeCertPin(p256Cert.certDer) }],
    });

    // Rejects mismatched alg metadata vs SPKI in cert DER.
    await NodeFSP.writeFile(
      NodePath.join(secretsDir, "tls-identity-mldsa65.bin"),
      JSON.stringify({
        v: 1,
        alg: "ml-dsa-65",
        privateKeyDerBase64: Buffer.from(NodeCrypto.randomBytes(16)).toString("base64"),
        certDerBase64: Buffer.from(p256Cert.certDer).toString("base64"),
      }),
    );
    await NodeFSP.writeFile(
      NodePath.join(userdataDir, "server-runtime.json"),
      JSON.stringify({
        version: 1,
        pid: process.pid,
        port: 3773,
        origin: "http://127.0.0.1:3773",
        startedAt: "2026-01-01T00:00:00.000Z",
        tlsAlgorithms: ["ml-dsa-65", "p256"],
      }),
    );
    const filtered = await readRemoteTlsPins(baseDir);
    assert.deepStrictEqual(filtered, {
      environmentId: "env-ssh-helper-1",
      pins: [{ alg: "p256", pin: computeCertPin(p256Cert.certDer) }],
    });

    // Pre-TLS server (no tlsAlgorithms, no stored certs) returns authenticated empty pins.
    await NodeFSP.rm(NodePath.join(secretsDir, "tls-identity-p256.bin"));
    await NodeFSP.rm(NodePath.join(secretsDir, "tls-identity-mldsa65.bin"));
    await NodeFSP.writeFile(
      NodePath.join(userdataDir, "server-runtime.json"),
      JSON.stringify({
        version: 1,
        pid: process.pid,
        port: 3773,
        origin: "http://127.0.0.1:3773",
        startedAt: "2026-01-01T00:00:00.000Z",
      }),
    );
    assert.deepStrictEqual(await readRemoteTlsPins(baseDir), {
      environmentId: "env-ssh-helper-1",
      pins: [],
    });

    // Explicit tlsAlgorithms: [] returns authenticated empty pins.
    await NodeFSP.writeFile(
      NodePath.join(userdataDir, "server-runtime.json"),
      JSON.stringify({
        version: 1,
        pid: process.pid,
        port: 3773,
        origin: "http://127.0.0.1:3773",
        startedAt: "2026-01-01T00:00:00.000Z",
        tlsAlgorithms: [],
      }),
    );
    assert.deepStrictEqual(await readRemoteTlsPins(baseDir), {
      environmentId: "env-ssh-helper-1",
      pins: [],
    });

    // Advertised TLS with missing cert files or unknown-only algorithms fails closed (null).
    await NodeFSP.writeFile(
      NodePath.join(userdataDir, "server-runtime.json"),
      JSON.stringify({
        version: 1,
        pid: process.pid,
        port: 3773,
        origin: "http://127.0.0.1:3773",
        startedAt: "2026-01-01T00:00:00.000Z",
        tlsAlgorithms: ["p256"],
      }),
    );
    assert.isNull(await readRemoteTlsPins(baseDir));

    await NodeFSP.writeFile(
      NodePath.join(userdataDir, "server-runtime.json"),
      JSON.stringify({
        version: 1,
        pid: process.pid,
        port: 3773,
        origin: "http://127.0.0.1:3773",
        startedAt: "2026-01-01T00:00:00.000Z",
        tlsAlgorithms: ["ml-dsa-87"],
      }),
    );
    assert.isNull(await readRemoteTlsPins(baseDir));

    // Corrupt server-runtime.json fails closed (null).
    await NodeFSP.writeFile(NodePath.join(userdataDir, "server-runtime.json"), "{corrupt");
    assert.isNull(await readRemoteTlsPins(baseDir));

    // Returns null when environment-id is absent.
    await NodeFSP.rm(NodePath.join(userdataDir, "server-runtime.json"));
    await NodeFSP.rm(NodePath.join(userdataDir, "environment-id"));
    assert.isNull(await readRemoteTlsPins(baseDir));
  } finally {
    await NodeFSP.rm(baseDir, { recursive: true, force: true });
  }
});
