import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

const TCP_TABLES = ["/proc/net/tcp", "/proc/net/tcp6"];
const OWNER_LOOKUP_TIMEOUT = "5 seconds";

export interface LocalSocketEndpoints {
  readonly remoteAddress?: string | undefined;
  readonly remotePort?: number | undefined;
  readonly localAddress?: string | undefined;
  readonly localPort?: number | undefined;
}

interface ConnectionEnd {
  readonly address: string;
  readonly port: number;
}

// Rows read `sl local_address rem_address st queues timer retransmits uid ...`, with addresses
// as HEXIP:HEXPORT and IPv4 bytes in little-endian order; tcp6 holds IPv4 as ::ffff:a.b.c.d.
const procAddresses = (ip: string, port: number): ReadonlyArray<string> => {
  const hexPort = port.toString(16).padStart(4, "0").toUpperCase();
  const normalized = ip.replace(/^::ffff:/i, "");
  if (normalized === "::1") {
    return [`00000000000000000000000001000000:${hexPort}`];
  }
  const octets = normalized.split(".").map(Number);
  if (octets.length !== 4 || octets.some((octet) => !Number.isInteger(octet))) {
    return [];
  }
  const v4 = octets
    .reverse()
    .map((octet) => octet.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return [`${v4}:${hexPort}`, `0000000000000000FFFF0000${v4}:${hexPort}`];
};

/** The owner of the row whose local end is the client and remote end is the listener. */
const procConnectionOwner = (
  tables: ReadonlyArray<string>,
  client: ConnectionEnd,
  listener: ConnectionEnd,
): number | undefined => {
  const clientEnds = procAddresses(client.address, client.port);
  const listenerEnds = procAddresses(listener.address, listener.port);
  if (clientEnds.length === 0 || listenerEnds.length === 0) return undefined;
  for (const line of tables.flatMap((table) => table.split("\n").slice(1))) {
    const [, local, remote, , , , , uid] = line.trim().split(/\s+/);
    if (
      local !== undefined &&
      remote !== undefined &&
      clientEnds.includes(local.toUpperCase()) &&
      listenerEnds.includes(remote.toUpperCase())
    ) {
      return Number(uid);
    }
  }
  return undefined;
};

const formatLsofHost = (address: string): string =>
  address.includes(":") ? `[${address}]` : address;

/**
 * The owner of the client's socket in `lsof -F un`, which prints a process as `p<pid>` and
 * `u<uid>`, then each of its sockets as `n<local>-><remote>`. Without root it lists this user's
 * processes only, so another user's client has no row.
 */
const lsofConnectionOwner = (
  output: string,
  client: ConnectionEnd,
  listener: ConnectionEnd,
): number | undefined => {
  const socket = `n${formatLsofHost(client.address)}:${client.port}->${formatLsofHost(listener.address)}:${listener.port}`;
  let owner: number | undefined;
  for (const line of output.split("\n").map((line) => line.trim())) {
    if (line.startsWith("p")) owner = undefined;
    else if (line.startsWith("u")) owner = Number(line.slice(1));
    else if (line === socket) return owner;
  }
  return undefined;
};

/**
 * Verifies on Linux and macOS that a local TCP peer belongs to the current OS user, refusing
 * connections whose owner cannot be read. Windows and other platforms have no owner lookup.
 */
export const makeLocalSocketOwnerCheck = Effect.gen(function* () {
  const fileSystem = yield* FileSystem.FileSystem;
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner;
  const platform = yield* HostProcess.Platform;
  const userId = yield* HostProcess.UserId;

  const commandOutput = (command: string, args: ReadonlyArray<string>) =>
    spawner.string(ChildProcess.make(command, args, { stdin: "ignore", stderr: "ignore" })).pipe(
      Effect.timeoutOption(OWNER_LOOKUP_TIMEOUT),
      Effect.map(Option.getOrElse(() => "")),
      Effect.orElseSucceed(() => ""),
    );

  const isOwnLinuxConnection = Effect.fn("LocalSocketOwner.isOwnLinuxConnection")(function* (
    client: ConnectionEnd,
    listener: ConnectionEnd,
  ) {
    const tables = yield* Effect.forEach(TCP_TABLES, (path) =>
      fileSystem.readFileString(path).pipe(Effect.orElseSucceed(() => "")),
    );
    const owner = procConnectionOwner(tables, client, listener);
    return owner !== undefined && owner === userId;
  });

  const isOwnMacConnection = Effect.fn("LocalSocketOwner.isOwnMacConnection")(function* (
    client: ConnectionEnd,
    listener: ConnectionEnd,
  ) {
    const sockets = yield* commandOutput("/usr/sbin/lsof", [
      "-nP",
      `-iTCP@${formatLsofHost(client.address)}:${client.port}`,
      "-F",
      "un",
    ]);
    const owner = lsofConnectionOwner(sockets, client, listener);
    return owner !== undefined && owner === userId;
  });

  return Effect.fn("LocalSocketOwner.isOwnConnection")(function* (socket: LocalSocketEndpoints) {
    if (platform !== "linux" && platform !== "darwin") return true;
    const { remoteAddress, remotePort, localAddress, localPort } = socket;
    if (!remoteAddress || !remotePort || !localAddress || !localPort) return false;
    // A dual-stack socket reports an IPv4 peer as ::ffff:a.b.c.d; the lookups print it plain.
    const plain = (address: string) => address.replace(/^::ffff:/i, "");
    const client = { address: plain(remoteAddress), port: remotePort };
    const listener = { address: plain(localAddress), port: localPort };
    return platform === "linux"
      ? yield* isOwnLinuxConnection(client, listener)
      : yield* isOwnMacConnection(client, listener);
  });
});
