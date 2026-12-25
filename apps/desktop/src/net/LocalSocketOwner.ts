import * as HostProcess from "@t3tools/shared/HostProcess";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Option from "effect/Option";
import * as ChildProcess from "effect/process/ChildProcess";
import * as ChildProcessSpawner from "effect/process/ChildProcessSpawner";

const TCP_TABLES = ["/proc/net/tcp", "/proc/net/tcp6"];
const LINUX_TCP_ESTABLISHED = "01";
const OWNER_LOOKUP_TIMEOUT = "5 seconds";

const WIN_AF_INET = 2;
const WIN_AF_INET6 = 23;
const WIN_TCP_TABLE_OWNER_PID_CONNECTIONS = 4;
const WIN_MIB_TCP_STATE_ESTAB = 5;
const WIN_ERROR_INSUFFICIENT_BUFFER = 122;
const WIN_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
const WIN_TOKEN_QUERY = 0x0008;
const WIN_TOKEN_USER = 1;
const WIN_TCP4_ROW_SIZE = 24;
const WIN_TCP6_ROW_SIZE = 56;
const WIN_MAX_SID_SIZE = 68;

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

export interface WindowsTcpConnectionRow {
  readonly state: number;
  readonly localAddress: string;
  readonly localPort: number;
  readonly remoteAddress: string;
  readonly remotePort: number;
  readonly owningPid: number;
}

export interface WindowsSocketOwnerApi {
  readonly listTcpConnections: (family: "ipv4" | "ipv6") => ReadonlyArray<WindowsTcpConnectionRow>;
  readonly openProcess: (pid: number) => bigint;
  readonly closeHandle: (handle: bigint) => void;
  readonly isProcessOwnedByCurrentUser: (processHandle: bigint) => boolean;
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

/** The owner of the ESTABLISHED row whose local end is the client and remote end is the listener. */
const procConnectionOwner = (
  tables: ReadonlyArray<string>,
  client: ConnectionEnd,
  listener: ConnectionEnd,
): number | undefined => {
  const clientEnds = procAddresses(client.address, client.port);
  const listenerEnds = procAddresses(listener.address, listener.port);
  if (clientEnds.length === 0 || listenerEnds.length === 0) return undefined;
  for (const line of tables.flatMap((table) => table.split("\n").slice(1))) {
    const [, local, remote, state, , , , uid] = line.trim().split(/\s+/);
    if (
      state?.toUpperCase() === LINUX_TCP_ESTABLISHED &&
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

const decodeNetworkPort = (dword: number): number => ((dword & 0xff) << 8) | ((dword >> 8) & 0xff);

const formatIpv4Bytes = (buf: Buffer, offset: number): string =>
  `${buf[offset]!}.${buf[offset + 1]!}.${buf[offset + 2]!}.${buf[offset + 3]!}`;

const formatIpv6Bytes = (buf: Buffer, offset: number): string => {
  let isLoopback = true;
  for (let i = 0; i < 15; i++) {
    if (buf[offset + i] !== 0) {
      isLoopback = false;
      break;
    }
  }
  if (isLoopback && buf[offset + 15] === 1) return "::1";
  let isV4Mapped = true;
  for (let i = 0; i < 10; i++) {
    if (buf[offset + i] !== 0) {
      isV4Mapped = false;
      break;
    }
  }
  if (isV4Mapped && buf[offset + 10] === 0xff && buf[offset + 11] === 0xff) {
    return formatIpv4Bytes(buf, offset + 12);
  }
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(offset + i).toString(16));
  }
  return groups.join(":");
};

export function parseWindowsTcp4Table(buffer: Buffer): ReadonlyArray<WindowsTcpConnectionRow> {
  if (buffer.length < 4) return [];
  const count = buffer.readUInt32LE(0);
  const rows: WindowsTcpConnectionRow[] = [];
  for (let index = 0; index < count; index++) {
    const offset = 4 + index * WIN_TCP4_ROW_SIZE;
    if (offset + WIN_TCP4_ROW_SIZE > buffer.length) break;
    rows.push({
      state: buffer.readUInt32LE(offset),
      localAddress: formatIpv4Bytes(buffer, offset + 4),
      localPort: decodeNetworkPort(buffer.readUInt32LE(offset + 8)),
      remoteAddress: formatIpv4Bytes(buffer, offset + 12),
      remotePort: decodeNetworkPort(buffer.readUInt32LE(offset + 16)),
      owningPid: buffer.readUInt32LE(offset + 20),
    });
  }
  return rows;
}

export function parseWindowsTcp6Table(buffer: Buffer): ReadonlyArray<WindowsTcpConnectionRow> {
  if (buffer.length < 4) return [];
  const count = buffer.readUInt32LE(0);
  const rows: WindowsTcpConnectionRow[] = [];
  for (let index = 0; index < count; index++) {
    const offset = 4 + index * WIN_TCP6_ROW_SIZE;
    if (offset + WIN_TCP6_ROW_SIZE > buffer.length) break;
    rows.push({
      localAddress: formatIpv6Bytes(buffer, offset),
      localPort: decodeNetworkPort(buffer.readUInt32LE(offset + 20)),
      remoteAddress: formatIpv6Bytes(buffer, offset + 24),
      remotePort: decodeNetworkPort(buffer.readUInt32LE(offset + 44)),
      state: buffer.readUInt32LE(offset + 48),
      owningPid: buffer.readUInt32LE(offset + 52),
    });
  }
  return rows;
}

const findWindowsEstablishedPid = (
  rows: ReadonlyArray<WindowsTcpConnectionRow>,
  client: ConnectionEnd,
  listener: ConnectionEnd,
): number | undefined => {
  const row = rows.find(
    (entry) =>
      entry.state === WIN_MIB_TCP_STATE_ESTAB &&
      entry.localAddress === client.address &&
      entry.localPort === client.port &&
      entry.remoteAddress === listener.address &&
      entry.remotePort === listener.port,
  );
  return row?.owningPid;
};

/**
 * Verifies Windows TCP peer ownership without PID-reuse TOCTOU: holding `OpenProcess` pins the
 * process while checking its token SID, and re-reading the TCP table proves the 4-tuple stayed ESTABLISHED.
 */
export function isOwnWindowsConnectionWithApi(
  api: WindowsSocketOwnerApi,
  client: ConnectionEnd,
  listener: ConnectionEnd,
): boolean {
  const isIpv6 = client.address.includes(":") || listener.address.includes(":");
  let matchedFamily: "ipv4" | "ipv6" = isIpv6 ? "ipv6" : "ipv4";
  let pid = findWindowsEstablishedPid(api.listTcpConnections(matchedFamily), client, listener);
  // Dual-stack IPv6 listeners record IPv4-mapped peers in AF_INET6 (`formatIpv6Bytes` strips `::ffff:`).
  if (pid === undefined && !isIpv6) {
    matchedFamily = "ipv6";
    pid = findWindowsEstablishedPid(api.listTcpConnections("ipv6"), client, listener);
  }
  if (pid === undefined || pid === 0) return false;
  const processHandle = api.openProcess(pid);
  if (processHandle === 0n) return false;
  try {
    if (!api.isProcessOwnedByCurrentUser(processHandle)) return false;
    const confirmedPid = findWindowsEstablishedPid(
      api.listTcpConnections(matchedFamily),
      client,
      listener,
    );
    return confirmedPid === pid;
  } finally {
    api.closeHandle(processHandle);
  }
}

export function makeRetryingWindowsApiLoader(
  loadApi: () => Promise<WindowsSocketOwnerApi>,
): () => Promise<WindowsSocketOwnerApi> {
  let cached: Promise<WindowsSocketOwnerApi> | undefined;
  return () => {
    if (cached !== undefined) return cached;
    const wrapped = loadApi().catch((error) => {
      if (cached === wrapped) {
        cached = undefined;
      }
      throw error;
    });
    cached = wrapped;
    return wrapped;
  };
}

const loadWindowsSocketOwnerApi = makeRetryingWindowsApiLoader(() => {
  // oxlint-disable-next-line t3code/no-global-process-runtime -- Windows FFI pointer width is a constant for the running binary.
  if (process.arch === "ia32") {
    return Promise.reject(new Error("32-bit Windows FFI socket owner lookup is unsupported."));
  }
  return import("ffi-rs").then(({ DataType, load, open }) => {
    const iphlpapi = "t3-iphlpapi";
    const kernel32 = "t3-kernel32";
    const advapi32 = "t3-advapi32";
    open({ library: iphlpapi, path: "iphlpapi.dll" });
    open({ library: kernel32, path: "kernel32.dll" });
    open({ library: advapi32, path: "advapi32.dll" });

    const closeHandle = (handle: bigint): void => {
      if (handle === 0n) return;
      load({
        library: kernel32,
        funcName: "CloseHandle",
        retType: DataType.I32,
        paramsType: [DataType.BigInt],
        paramsValue: [handle],
      });
    };

    const readHandlePointer = (buf: Buffer): bigint => buf.readBigUInt64LE(0);

    const readTokenUserSidBytes = (processHandle: bigint): Buffer | undefined => {
      const tokenOut = Buffer.alloc(8);
      const opened =
        (load({
          library: advapi32,
          funcName: "OpenProcessToken",
          retType: DataType.I32,
          paramsType: [DataType.BigInt, DataType.U32, DataType.U8Array],
          paramsValue: [processHandle, WIN_TOKEN_QUERY, tokenOut],
        }) as number) !== 0;
      if (!opened) return undefined;
      const tokenHandle = readHandlePointer(tokenOut);
      if (tokenHandle === 0n) return undefined;
      try {
        const retLen = Buffer.alloc(4);
        // Probe required size first (returns 0 with ERROR_INSUFFICIENT_BUFFER).
        load({
          library: advapi32,
          funcName: "GetTokenInformation",
          retType: DataType.I32,
          paramsType: [
            DataType.BigInt,
            DataType.U32,
            DataType.BigInt,
            DataType.U32,
            DataType.U8Array,
          ],
          paramsValue: [tokenHandle, WIN_TOKEN_USER, 0n, 0, retLen],
        });
        const needed = retLen.readUInt32LE(0);
        if (needed < 8 || needed > 65_536) return undefined;
        const tokenUserBuf = Buffer.alloc(needed);
        const ok =
          (load({
            library: advapi32,
            funcName: "GetTokenInformation",
            retType: DataType.I32,
            paramsType: [
              DataType.BigInt,
              DataType.U32,
              DataType.U8Array,
              DataType.U32,
              DataType.U8Array,
            ],
            paramsValue: [tokenHandle, WIN_TOKEN_USER, tokenUserBuf, needed, retLen],
          }) as number) !== 0;
        if (!ok) return undefined;
        const sidPtr = readHandlePointer(tokenUserBuf);
        if (sidPtr === 0n) return undefined;
        const sidLength = load({
          library: advapi32,
          funcName: "GetLengthSid",
          retType: DataType.U32,
          paramsType: [DataType.BigInt],
          paramsValue: [sidPtr],
        }) as number;
        if (sidLength === 0 || sidLength > WIN_MAX_SID_SIZE) return undefined;
        const sidCopy = Buffer.alloc(sidLength);
        const copied =
          (load({
            library: advapi32,
            funcName: "CopySid",
            retType: DataType.I32,
            paramsType: [DataType.U32, DataType.U8Array, DataType.BigInt],
            paramsValue: [sidLength, sidCopy, sidPtr],
          }) as number) !== 0;
        return copied ? sidCopy : undefined;
      } finally {
        closeHandle(tokenHandle);
      }
    };

    const currentProcessHandle = load({
      library: kernel32,
      funcName: "GetCurrentProcess",
      retType: DataType.BigInt,
      paramsType: [],
      paramsValue: [],
    }) as bigint;
    const currentUserSid = readTokenUserSidBytes(currentProcessHandle);
    if (currentUserSid === undefined) {
      throw new Error("Could not read current Windows process token SID.");
    }

    const listTcpConnections = (
      family: "ipv4" | "ipv6",
    ): ReadonlyArray<WindowsTcpConnectionRow> => {
      const af = family === "ipv6" ? WIN_AF_INET6 : WIN_AF_INET;
      const sizeBuf = Buffer.alloc(4);
      let capacity = 16 * 1024;
      for (let attempt = 0; attempt < 4; attempt++) {
        sizeBuf.writeUInt32LE(capacity, 0);
        const tableBuf = Buffer.alloc(capacity);
        const status = load({
          library: iphlpapi,
          funcName: "GetExtendedTcpTable",
          retType: DataType.U32,
          paramsType: [
            DataType.U8Array,
            DataType.U8Array,
            DataType.I32,
            DataType.U32,
            DataType.U32,
            DataType.U32,
          ],
          paramsValue: [tableBuf, sizeBuf, 0, af, WIN_TCP_TABLE_OWNER_PID_CONNECTIONS, 0],
        }) as number;
        if (status === 0) {
          return family === "ipv6"
            ? parseWindowsTcp6Table(tableBuf)
            : parseWindowsTcp4Table(tableBuf);
        }
        if (status !== WIN_ERROR_INSUFFICIENT_BUFFER) return [];
        const requested = sizeBuf.readUInt32LE(0);
        capacity = Math.max(requested + 4096, capacity * 2);
        if (capacity > 16 * 1024 * 1024) return [];
      }
      return [];
    };

    return {
      listTcpConnections,
      openProcess: (pid) =>
        load({
          library: kernel32,
          funcName: "OpenProcess",
          retType: DataType.BigInt,
          paramsType: [DataType.U32, DataType.I32, DataType.U32],
          paramsValue: [WIN_PROCESS_QUERY_LIMITED_INFORMATION, 0, pid],
        }) as bigint,
      closeHandle,
      isProcessOwnedByCurrentUser: (processHandle) => {
        const targetSid = readTokenUserSidBytes(processHandle);
        return targetSid !== undefined && targetSid.equals(currentUserSid);
      },
    } satisfies WindowsSocketOwnerApi;
  });
});

/**
 * Verifies on Linux, macOS, and Windows that a local TCP peer belongs to the current OS user,
 * refusing connections whose owner cannot be read.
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

  const isOwnWindowsConnection = Effect.fn("LocalSocketOwner.isOwnWindowsConnection")(function* (
    client: ConnectionEnd,
    listener: ConnectionEnd,
  ) {
    return yield* Effect.tryPromise({
      try: () =>
        loadWindowsSocketOwnerApi().then((api) =>
          isOwnWindowsConnectionWithApi(api, client, listener),
        ),
      catch: () => undefined,
    }).pipe(Effect.orElseSucceed(() => false));
  });

  return Effect.fn("LocalSocketOwner.isOwnConnection")(function* (socket: LocalSocketEndpoints) {
    if (platform !== "linux" && platform !== "darwin" && platform !== "win32") return false;
    const { remoteAddress, remotePort, localAddress, localPort } = socket;
    if (!remoteAddress || !remotePort || !localAddress || !localPort) return false;
    // A dual-stack socket reports an IPv4 peer as ::ffff:a.b.c.d; the lookups print it plain.
    const plain = (address: string) => address.replace(/^::ffff:/i, "");
    const client = { address: plain(remoteAddress), port: remotePort };
    const listener = { address: plain(localAddress), port: localPort };
    if (platform === "linux") return yield* isOwnLinuxConnection(client, listener);
    if (platform === "darwin") return yield* isOwnMacConnection(client, listener);
    return yield* isOwnWindowsConnection(client, listener);
  });
});
