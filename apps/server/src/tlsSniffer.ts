// oxlint-disable effecttsgo/node-builtin-import, effecttsgo/global-timers -- Multiplexes TLS 1.3 and HTTP on a raw Node http.Server listener with a per-socket sniff deadline.
import type { TlsIdentityAlgorithm } from "@t3tools/contracts/auth";
import { computeCertPin, extractCertSpkiAlgorithm } from "@t3tools/shared/keyPin";
import type * as HttpServerRequest from "effect/http/HttpServerRequest";
import type * as NodeHttp from "node:http";
import type * as NodeNet from "node:net";
import * as NodeTls from "node:tls";

const TLS_HANDSHAKE_RECORD_TYPE = 0x16;
const DEFAULT_SNIFF_TIMEOUT_MS = 10_000;

export interface DirectTlsSocketInfo {
  readonly certDer: Uint8Array;
  readonly certPin: string;
  readonly alg: TlsIdentityAlgorithm | undefined;
  readonly sessionReused: boolean;
  readonly protocol: string | null;
  readonly cipher: string | undefined;
}

const directTlsSockets = new WeakMap<object, DirectTlsSocketInfo>();

function socketFromRequest(request: HttpServerRequest.HttpServerRequest): object | undefined {
  const source = request.source as { readonly socket?: unknown } | undefined;
  if (source === undefined || source === null || typeof source !== "object") return undefined;
  return typeof source.socket === "object" && source.socket !== null ? source.socket : undefined;
}

/**
 * Returns direct-TLS metadata only for sockets accepted by this server's own TLS listener.
 * Never trusts `X-Forwarded-Proto` or any other header.
 */
export function getDirectTlsSocketInfo(
  request: HttpServerRequest.HttpServerRequest,
): DirectTlsSocketInfo | undefined {
  const socket = socketFromRequest(request);
  return socket === undefined ? undefined : directTlsSockets.get(socket);
}

export function isDirectTlsRequest(request: HttpServerRequest.HttpServerRequest): boolean {
  return getDirectTlsSocketInfo(request) !== undefined;
}

export interface AttachedTlsSniffer {
  readonly tlsServer: NodeTls.Server;
}

/**
 * Multiplexes TLS 1.3 and plain HTTP on one Node `http.Server` by peeking only the first byte.
 * Peeking and unshifting preserves split multi-segment `X25519MLKEM768` ClientHellos intact.
 */
export function attachTlsSniffer(
  httpServer: NodeHttp.Server,
  tlsOptions: NodeTls.TlsOptions,
  options?: {
    readonly sniffTimeoutMs?: number;
  },
): AttachedTlsSniffer {
  const sniffTimeoutMs = options?.sniffTimeoutMs ?? DEFAULT_SNIFF_TIMEOUT_MS;
  const httpConnectionListeners = httpServer.listeners("connection") as Array<
    (socket: NodeNet.Socket) => void
  >;
  httpServer.removeAllListeners("connection");

  const dispatchToHttp = (socket: NodeNet.Socket) => {
    for (const listener of httpConnectionListeners) {
      listener.call(httpServer, socket);
    }
  };

  const tlsServer = NodeTls.createServer(tlsOptions, (tlsSocket) => {
    const rawCert = tlsSocket.getCertificate();
    const certDer =
      rawCert !== null &&
      typeof rawCert === "object" &&
      "raw" in rawCert &&
      Buffer.isBuffer(rawCert.raw)
        ? Uint8Array.from(rawCert.raw)
        : new Uint8Array(0);
    if (certDer.byteLength > 0) {
      directTlsSockets.set(tlsSocket, {
        certDer,
        certPin: computeCertPin(certDer),
        alg: extractCertSpkiAlgorithm(certDer),
        sessionReused: tlsSocket.isSessionReused(),
        protocol: tlsSocket.getProtocol(),
        cipher: tlsSocket.getCipher()?.name,
      });
    }
    tlsSocket.on("error", () => {
      // Client disconnects or abrupt resets after handshake must not crash the listener.
    });
    dispatchToHttp(tlsSocket);
  });

  tlsServer.on("tlsClientError", (_error, tlsSocket) => {
    tlsSocket.destroy();
  });

  httpServer.on("connection", (rawSocket: NodeNet.Socket) => {
    // Earlier connection guards (such as closeNonPrivateNetworkConnections) may destroy the socket first.
    if (rawSocket.destroyed) return;

    let routed = false;
    const cleanup = () => {
      clearTimeout(timer);
      rawSocket.removeListener("readable", onReadable);
      rawSocket.removeListener("end", onClose);
      rawSocket.removeListener("close", onClose);
      rawSocket.removeListener("error", onError);
    };

    const onClose = () => {
      if (routed) return;
      routed = true;
      cleanup();
      if (!rawSocket.destroyed) {
        rawSocket.destroy();
      }
    };

    const onError = () => {
      if (routed) return;
      routed = true;
      cleanup();
      rawSocket.destroy();
    };

    const onReadable = () => {
      if (routed || rawSocket.destroyed) return;
      const chunk = rawSocket.read() as Buffer | null;
      if (chunk === null || chunk.byteLength === 0) {
        if (rawSocket.readableEnded) {
          onClose();
        }
        return;
      }
      routed = true;
      cleanup();
      const firstByte = chunk[0]!;
      rawSocket.unshift(chunk);
      if (firstByte === TLS_HANDSHAKE_RECORD_TYPE) {
        // http.Server enables allowHalfOpen on accepted sockets; disable it before handing off to
        // tls.Server so client disconnects during handshake tear down the underlying TCP socket.
        rawSocket.allowHalfOpen = false;
        tlsServer.emit("connection", rawSocket);
      } else {
        dispatchToHttp(rawSocket);
      }
    };

    const timer = setTimeout(() => {
      if (routed) return;
      routed = true;
      cleanup();
      rawSocket.destroy();
    }, sniffTimeoutMs);
    timer.unref();

    rawSocket.on("readable", onReadable);
    rawSocket.once("end", onClose);
    rawSocket.once("close", onClose);
    rawSocket.once("error", onError);
    onReadable();
  });

  httpServer.once("close", () => {
    tlsServer.close();
  });

  return { tlsServer };
}
