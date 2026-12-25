import { describe, expect, it } from "vite-plus/test";

import {
  isOwnWindowsConnectionWithApi,
  makeRetryingWindowsApiLoader,
  parseWindowsTcp4Table,
  parseWindowsTcp6Table,
  type WindowsSocketOwnerApi,
  type WindowsTcpConnectionRow,
} from "./LocalSocketOwner.ts";

function buildTcp4Table(
  rows: ReadonlyArray<{
    readonly state: number;
    readonly localIp: readonly [number, number, number, number];
    readonly localPort: number;
    readonly remoteIp: readonly [number, number, number, number];
    readonly remotePort: number;
    readonly pid: number;
  }>,
): Buffer {
  const buf = Buffer.alloc(4 + rows.length * 24);
  buf.writeUInt32LE(rows.length, 0);
  rows.forEach((row, index) => {
    const off = 4 + index * 24;
    buf.writeUInt32LE(row.state, off);
    buf.set(row.localIp, off + 4);
    buf.writeUInt16BE(row.localPort, off + 8);
    buf.set(row.remoteIp, off + 12);
    buf.writeUInt16BE(row.remotePort, off + 16);
    buf.writeUInt32LE(row.pid, off + 20);
  });
  return buf;
}

function buildTcp6Table(
  rows: ReadonlyArray<{
    readonly localIp: Buffer;
    readonly localPort: number;
    readonly remoteIp: Buffer;
    readonly remotePort: number;
    readonly state: number;
    readonly pid: number;
  }>,
): Buffer {
  const buf = Buffer.alloc(4 + rows.length * 56);
  buf.writeUInt32LE(rows.length, 0);
  rows.forEach((row, index) => {
    const off = 4 + index * 56;
    row.localIp.copy(buf, off);
    buf.writeUInt16BE(row.localPort, off + 20);
    row.remoteIp.copy(buf, off + 24);
    buf.writeUInt16BE(row.remotePort, off + 44);
    buf.writeUInt32LE(row.state, off + 48);
    buf.writeUInt32LE(row.pid, off + 52);
  });
  return buf;
}

const CLIENT = { address: "127.0.0.1", port: 54321 };
const LISTENER = { address: "127.0.0.1", port: 3773 };
const ESTAB_ROW: WindowsTcpConnectionRow = {
  state: 5,
  localAddress: CLIENT.address,
  localPort: CLIENT.port,
  remoteAddress: LISTENER.address,
  remotePort: LISTENER.port,
  owningPid: 4242,
};

describe("Windows LocalSocketOwner", () => {
  it("parses IPv4 and IPv6 owner-PID TCP tables", () => {
    const v4 = parseWindowsTcp4Table(
      buildTcp4Table([
        {
          state: 5,
          localIp: [127, 0, 0, 1],
          localPort: 54321,
          remoteIp: [127, 0, 0, 1],
          remotePort: 3773,
          pid: 4242,
        },
      ]),
    );
    expect(v4).toEqual([ESTAB_ROW]);

    const loopback6 = Buffer.alloc(16);
    loopback6[15] = 1;
    const v6 = parseWindowsTcp6Table(
      buildTcp6Table([
        {
          localIp: loopback6,
          localPort: 54322,
          remoteIp: loopback6,
          remotePort: 3773,
          state: 5,
          pid: 999,
        },
      ]),
    );
    expect(v6).toEqual([
      {
        state: 5,
        localAddress: "::1",
        localPort: 54322,
        remoteAddress: "::1",
        remotePort: 3773,
        owningPid: 999,
      },
    ]);
  });

  it("accepts an ESTABLISHED socket owned by the current user and closes the process handle", () => {
    const closed: bigint[] = [];
    const api: WindowsSocketOwnerApi = {
      listTcpConnections: () => [ESTAB_ROW],
      openProcess: (pid) => (pid === 4242 ? 100n : 0n),
      closeHandle: (h) => void closed.push(h),
      isProcessOwnedByCurrentUser: (h) => h === 100n,
    };
    expect(isOwnWindowsConnectionWithApi(api, CLIENT, LISTENER)).toBe(true);
    expect(closed).toEqual([100n]);
  });

  it("falls back to AF_INET6 for dual-stack IPv4-mapped IPv6 sockets and re-checks the matched family", () => {
    const queriedFamilies: Array<"ipv4" | "ipv6"> = [];
    const closed: bigint[] = [];
    const api: WindowsSocketOwnerApi = {
      listTcpConnections: (family) => {
        queriedFamilies.push(family);
        return family === "ipv6" ? [ESTAB_ROW] : [];
      },
      openProcess: (pid) => (pid === 4242 ? 105n : 0n),
      closeHandle: (h) => void closed.push(h),
      isProcessOwnedByCurrentUser: (h) => h === 105n,
    };
    expect(isOwnWindowsConnectionWithApi(api, CLIENT, LISTENER)).toBe(true);
    expect(queriedFamilies).toEqual(["ipv4", "ipv6", "ipv6"]);
    expect(closed).toEqual([105n]);
  });

  it("rejects PID-reuse TOCTOU when the 4-tuple disappears or changes PID before re-check", () => {
    let calls = 0;
    const closed: bigint[] = [];
    const api: WindowsSocketOwnerApi = {
      listTcpConnections: () => (++calls === 1 ? [ESTAB_ROW] : []),
      openProcess: () => 200n,
      closeHandle: (h) => void closed.push(h),
      isProcessOwnedByCurrentUser: () => true,
    };
    expect(isOwnWindowsConnectionWithApi(api, CLIENT, LISTENER)).toBe(false);
    expect(calls).toBe(2);
    expect(closed).toEqual([200n]);
  });

  it("rejects non-ESTABLISHED states, SID mismatches, and inaccessible processes", () => {
    expect(
      isOwnWindowsConnectionWithApi(
        {
          listTcpConnections: () => [{ ...ESTAB_ROW, state: 11 }],
          openProcess: () => 300n,
          closeHandle: () => undefined,
          isProcessOwnedByCurrentUser: () => true,
        },
        CLIENT,
        LISTENER,
      ),
    ).toBe(false);

    const closed: bigint[] = [];
    expect(
      isOwnWindowsConnectionWithApi(
        {
          listTcpConnections: () => [ESTAB_ROW],
          openProcess: () => 301n,
          closeHandle: (h) => void closed.push(h),
          isProcessOwnedByCurrentUser: () => false,
        },
        CLIENT,
        LISTENER,
      ),
    ).toBe(false);
    expect(closed).toEqual([301n]);

    expect(
      isOwnWindowsConnectionWithApi(
        {
          listTcpConnections: () => [ESTAB_ROW],
          openProcess: () => 0n,
          closeHandle: () => undefined,
          isProcessOwnedByCurrentUser: () => true,
        },
        CLIENT,
        LISTENER,
      ),
    ).toBe(false);
  });

  it("clears the cached Windows API loader promise after rejection and caches once resolved", async () => {
    let attempts = 0;
    const api: WindowsSocketOwnerApi = {
      listTcpConnections: () => [],
      openProcess: () => 0n,
      closeHandle: () => undefined,
      isProcessOwnedByCurrentUser: () => false,
    };
    const load = makeRetryingWindowsApiLoader(async () => {
      attempts += 1;
      if (attempts === 1) {
        throw new Error("transient native load error");
      }
      return api;
    });

    await expect(load()).rejects.toThrow("transient native load error");
    expect(attempts).toBe(1);

    await expect(load()).resolves.toBe(api);
    await expect(load()).resolves.toBe(api);
    expect(attempts).toBe(2);
  });
});
