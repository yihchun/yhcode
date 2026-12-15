import * as NodeNet from "node:net";

import { type PinnedTlsContext, PinnedTlsError } from "@t3tools/shared/pinnedTlsClient";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

export interface ParsedRemoteHttpOrigin {
  readonly origin: string;
  readonly host: string;
  readonly port: number;
}

export function parseRemoteHttpOrigin(rawUrl: string): ParsedRemoteHttpOrigin | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:") return null;
    const host = parsed.hostname.replace(/^\[|\]$/g, "");
    if (!host) return null;
    const port = parsed.port ? Number(parsed.port) : 80;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { origin: parsed.origin, host, port };
  } catch {
    return null;
  }
}

function isLoopbackRemoteAddress(address: string | undefined): boolean {
  if (address === undefined) return false;
  const plain = address.replace(/^::ffff:/i, "");
  return plain === "127.0.0.1" || plain === "::1";
}

export interface ManagedLoopbackServer {
  readonly server: NodeNet.Server;
  readonly localPort: number;
  readonly localHttpBaseUrl: string;
  readonly localWsBaseUrl: string;
  readonly activeSockets: Set<NodeNet.Socket>;
  readonly destroyConnections: () => void;
  readonly close: () => Promise<void>;
}

export class PinnedLoopbackForwardBindError extends Schema.TaggedError<PinnedLoopbackForwardBindError>()(
  "PinnedLoopbackForwardBindError",
  {
    origin: Schema.String,
    message: Schema.String,
    cause: Schema.optionalKey(Schema.Defect()),
  },
) {}

const isPinnedTlsError = Schema.is(PinnedTlsError);

function isCertificateRejectedError(error: unknown): boolean {
  return isPinnedTlsError(error) && error.reason === "certificate_rejected";
}

export interface LoopbackForwardUpstream {
  readonly remote: ParsedRemoteHttpOrigin;
  readonly context: PinnedTlsContext;
}

export const startLoopbackForward = Effect.fn("desktop.tls.startLoopbackForward")(function* (
  input: (
    | {
        readonly remote: ParsedRemoteHttpOrigin;
        readonly getContext: () => PinnedTlsContext | undefined;
        readonly getUpstream?: undefined;
      }
    | {
        readonly remote?: ParsedRemoteHttpOrigin;
        readonly getContext?: undefined;
        readonly getUpstream: () => LoopbackForwardUpstream | undefined;
        readonly originLabel?: string;
      }
  ) & {
    readonly isOwnLocalSocket: (socket: NodeNet.Socket) => Effect.Effect<boolean>;
    readonly onCertRejected?: () => Promise<PinnedTlsContext | null>;
    readonly onHandshakeError?: (error: unknown) => void;
  },
) {
  const originLabel =
    input.remote?.origin ?? (input.getUpstream ? input.originLabel : undefined) ?? "local-backend";
  const runtimeServices = yield* Effect.context<never>();
  const runEffect = Effect.runPromiseWith(runtimeServices);
  return yield* Effect.callback<ManagedLoopbackServer, PinnedLoopbackForwardBindError>((resume) => {
    const activeSockets = new Set<NodeNet.Socket>();
    const establishedSockets = new Set<NodeNet.Socket>();
    let closed = false;
    let cancelled = false;

    const server = NodeNet.createServer({ allowHalfOpen: false }, (localSocket) => {
      if (closed || !isLoopbackRemoteAddress(localSocket.remoteAddress)) {
        localSocket.destroy();
        return;
      }
      // Hold all bytes until the pinned TLS 1.3 handshake validates the peer certificate.
      localSocket.pause();
      activeSockets.add(localSocket);

      const abortController = new AbortController();
      localSocket.once("close", () => {
        activeSockets.delete(localSocket);
        establishedSockets.delete(localSocket);
        abortController.abort();
      });
      localSocket.on("error", () => {
        localSocket.destroy();
      });

      const connectUpstream = async () => {
        const ownConnection = await runEffect(
          input.isOwnLocalSocket(localSocket).pipe(Effect.orElseSucceed(() => false)),
        );
        if (!ownConnection || closed || localSocket.destroyed) {
          localSocket.destroy();
          return;
        }
        const upstream = input.getUpstream
          ? input.getUpstream()
          : (() => {
              const context = input.getContext();
              return context === undefined ? undefined : { remote: input.remote, context };
            })();
        if (upstream === undefined) {
          localSocket.destroy();
          return;
        }
        const { remote, context: ctx } = upstream;
        let tlsSocket;
        try {
          tlsSocket = await ctx.openSocket({
            host: remote.host,
            port: remote.port,
            signal: abortController.signal,
          });
        } catch (error) {
          input.onHandshakeError?.(error);
          if (
            !localSocket.destroyed &&
            isCertificateRejectedError(error) &&
            input.onCertRejected !== undefined
          ) {
            const refreshed = await input.onCertRejected();
            if (refreshed !== null && !localSocket.destroyed) {
              try {
                tlsSocket = await refreshed.openSocket({
                  host: remote.host,
                  port: remote.port,
                  signal: abortController.signal,
                });
              } catch {
                localSocket.destroy();
                return;
              }
            } else {
              localSocket.destroy();
              return;
            }
          } else {
            localSocket.destroy();
            return;
          }
        }

        if (closed || localSocket.destroyed || tlsSocket.destroyed) {
          localSocket.destroy();
          tlsSocket.destroy();
          return;
        }

        tlsSocket.on("error", () => {
          localSocket.destroy();
          tlsSocket.destroy();
        });
        tlsSocket.once("close", (hadError) => {
          if (hadError) {
            localSocket.destroy();
          } else {
            localSocket.end();
          }
        });
        localSocket.once("close", (hadError) => {
          if (hadError) {
            tlsSocket.destroy();
          } else {
            tlsSocket.end();
          }
        });

        establishedSockets.add(localSocket);
        localSocket.pipe(tlsSocket);
        tlsSocket.pipe(localSocket);
      };

      void connectUpstream();
    });

    server.once("error", (cause) => {
      if (cancelled) return;
      resume(
        Effect.fail(
          new PinnedLoopbackForwardBindError({
            origin: originLabel,
            message: `Could not bind local pinned-TLS forward for ${originLabel}.`,
            cause,
          }),
        ),
      );
    });

    server.listen(0, "127.0.0.1", () => {
      if (cancelled) {
        server.close();
        return;
      }
      const address = server.address();
      if (address === null || typeof address === "string") {
        server.close();
        resume(
          Effect.fail(
            new PinnedLoopbackForwardBindError({
              origin: originLabel,
              message: `Could not resolve local pinned-TLS forward port for ${originLabel}.`,
            }),
          ),
        );
        return;
      }
      const localPort = address.port;
      const destroyConnections = () => {
        // Destroy only sockets already piped to a previous context; paused sockets waiting
        // on a single-flight re-pin proceed on the refreshed context.
        for (const socket of establishedSockets) {
          socket.destroy();
        }
        establishedSockets.clear();
      };
      const close = () =>
        new Promise<void>((resolve) => {
          if (closed) {
            resolve();
            return;
          }
          closed = true;
          for (const socket of activeSockets) {
            socket.destroy();
          }
          activeSockets.clear();
          establishedSockets.clear();
          server.close(() => resolve());
        });
      resume(
        Effect.succeed({
          server,
          localPort,
          localHttpBaseUrl: `http://127.0.0.1:${localPort}/`,
          localWsBaseUrl: `ws://127.0.0.1:${localPort}/`,
          activeSockets,
          destroyConnections,
          close,
        }),
      );
    });

    return Effect.sync(() => {
      cancelled = true;
      closed = true;
      for (const socket of activeSockets) {
        socket.destroy();
      }
      activeSockets.clear();
      establishedSockets.clear();
      server.close();
    });
  });
});
