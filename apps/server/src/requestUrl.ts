import * as NodeNet from "node:net";
import * as Option from "effect/Option";
import * as HttpServerRequest from "effect/http/HttpServerRequest";

import { isDirectTlsRequest } from "./tlsSniffer.ts";

const LOOPBACK_URL_HOSTNAMES = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

function normalizePeerIp(value: string | null | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (trimmed.length === 0) return undefined;
  return trimmed.startsWith("::ffff:") ? trimmed.slice("::ffff:".length) : trimmed;
}

function isLoopbackIp(address: string): boolean {
  return (NodeNet.isIPv4(address) && address.startsWith("127.")) || address === "::1";
}

/**
 * Whether the request arrived from a loopback TCP peer (a local browser or local reverse proxy).
 * Real Node sockets fail closed if the peer address is missing; synthetic Web `Request`s check URL host.
 */
export function isLoopbackPeerRequest(request: HttpServerRequest.HttpServerRequest): boolean {
  const source = request.source;
  if (source !== null && typeof source === "object") {
    if ("socket" in source || "remoteAddress" in source) {
      const candidate = source as {
        readonly remoteAddress?: string | null;
        readonly socket?: { readonly remoteAddress?: string | null };
      };
      const ip = normalizePeerIp(candidate.socket?.remoteAddress ?? candidate.remoteAddress);
      return ip !== undefined && isLoopbackIp(ip);
    }
    if (source instanceof Request) {
      const parsed = URL.parse(source.url);
      if (parsed === null) return false;
      const hostname = parsed.hostname.toLowerCase();
      return (
        LOOPBACK_URL_HOSTNAMES.has(hostname) ||
        (NodeNet.isIPv4(hostname) && hostname.startsWith("127."))
      );
    }
  }
  return false;
}

function hasProxyForwardingHeaders(request: HttpServerRequest.HttpServerRequest): boolean {
  return (
    request.headers["x-forwarded-for"] !== undefined ||
    request.headers["forwarded"] !== undefined ||
    request.headers["cf-ray"] !== undefined
  );
}

/**
 * Whether the request arrived directly from a same-machine loopback client (not forwarded by a
 * local plain-HTTP reverse proxy or tunnel carrying `X-Forwarded-For`, `Forwarded`, or `CF-Ray`).
 */
export function isDirectLoopbackClientRequest(
  request: HttpServerRequest.HttpServerRequest,
): boolean {
  return isLoopbackPeerRequest(request) && !hasProxyForwardingHeaders(request);
}

/**
 * Trusts `X-Forwarded-Proto: https` only when received from a loopback peer (local reverse proxy),
 * preventing non-loopback peers from spoofing HTTPS termination.
 */
function isTrustedForwardedHttps(request: HttpServerRequest.HttpServerRequest): boolean {
  return (
    request.headers["x-forwarded-proto"]?.trim().toLowerCase() === "https" &&
    isLoopbackPeerRequest(request)
  );
}

/**
 * Whether this request arrived over an encrypted transport: direct pinned TLS 1.3 on the server's
 * own socket, native HTTPS, or a loopback reverse proxy terminating TLS (`X-Forwarded-Proto: https`).
 */
export function isEncryptedTransport(request: HttpServerRequest.HttpServerRequest): boolean {
  if (
    isDirectTlsRequest(request) ||
    request.protocol === "https" ||
    isTrustedForwardedHttps(request)
  ) {
    return true;
  }
  const source = request.source;
  if (source !== null && typeof source === "object") {
    if (source instanceof Request) {
      return URL.parse(source.url)?.protocol === "https:";
    }
    if ("socket" in source) {
      const socket = (source as { readonly socket?: { readonly encrypted?: boolean } }).socket;
      if (socket?.encrypted === true) {
        return true;
      }
    }
  }
  return false;
}

/**
 * `HttpServerRequest.toURL` that honors `X-Forwarded-Proto: https` only from loopback reverse
 * proxies, while ensuring requests on a direct TLS socket keep their `http://` URL (pinned TLS sits
 * below HTTP so DPoP `htu`, OAuth metadata, and redirects match unchanged).
 */
export const requestUrl = (request: HttpServerRequest.HttpServerRequest): Option.Option<URL> =>
  HttpServerRequest.toURL(
    isTrustedForwardedHttps(request)
      ? request.protocol !== "https"
        ? request.modify({ protocol: "https" })
        : request
      : isDirectTlsRequest(request)
        ? request.modify({ protocol: "http" })
        : request,
  );
