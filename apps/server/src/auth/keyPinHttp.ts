import { AUTH_KEY_PIN_PATH } from "@t3tools/contracts/auth";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import * as HttpRouter from "effect/http/HttpRouter";
import * as HttpServerRequest from "effect/http/HttpServerRequest";
import * as HttpServerResponse from "effect/http/HttpServerResponse";

import { getDirectTlsSocketInfo } from "../tlsSniffer.ts";
import * as KeyPinService from "./KeyPinService.ts";

const NO_STORE_HEADERS = {
  "cache-control": "no-store",
  pragma: "no-cache",
} as const;

const readBoundedBody = Effect.fn("keyPinHttp.readBoundedBody")(function* (
  request: HttpServerRequest.HttpServerRequest,
) {
  const contentLength = request.headers["content-length"];
  if (contentLength !== undefined) {
    const parsedLength = Number(contentLength);
    if (
      !Number.isInteger(parsedLength) ||
      parsedLength < 0 ||
      parsedLength > KeyPinService.KEY_PIN_MAX_BODY_BYTES
    ) {
      return Option.none<Uint8Array>();
    }
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  const readOk = yield* Stream.runForEach(request.stream, (chunk) =>
    Effect.suspend(() => {
      total += chunk.byteLength;
      if (total > KeyPinService.KEY_PIN_MAX_BODY_BYTES) {
        return Effect.fail("body_too_large" as const);
      }
      chunks.push(chunk);
      return Effect.void;
    }),
  ).pipe(
    Effect.as(true),
    Effect.orElseSucceed(() => false),
  );
  if (!readOk) return Option.none<Uint8Array>();
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return Option.some(combined);
});

const rawSocketRemoteAddress = (
  request: HttpServerRequest.HttpServerRequest,
): string | undefined => {
  const source = request.source as
    | { readonly socket?: { readonly remoteAddress?: unknown } }
    | undefined;
  if (typeof source?.socket?.remoteAddress === "string") {
    return source.socket.remoteAddress;
  }
  return Option.getOrUndefined(request.remoteAddress);
};

export const layer = Layer.unwrap(
  Effect.gen(function* () {
    const keyPinService = yield* KeyPinService.KeyPinService;
    return HttpRouter.add(
      "POST",
      AUTH_KEY_PIN_PATH,
      Effect.gen(function* () {
        const request = yield* HttpServerRequest.HttpServerRequest;
        const tlsInfo = getDirectTlsSocketInfo(request);
        // Direct full-handshake TLS only: never trust X-Forwarded-Proto, and reject resumed sessions
        // because OpenSSL only exposes the negotiated server cert reliably on full handshakes.
        if (tlsInfo === undefined || tlsInfo.sessionReused || tlsInfo.certDer.byteLength === 0) {
          return HttpServerResponse.text("Direct TLS connection required.", {
            status: 421,
            headers: NO_STORE_HEADERS,
          });
        }

        const bodyBytes = yield* readBoundedBody(request);
        if (Option.isNone(bodyBytes)) {
          return HttpServerResponse.text("Bad Request", {
            status: 400,
            headers: NO_STORE_HEADERS,
          });
        }

        const parsed = KeyPinService.parseKeyPinBody(bodyBytes.value);
        if (parsed === undefined) {
          return HttpServerResponse.text("Bad Request", {
            status: 400,
            headers: NO_STORE_HEADERS,
          });
        }

        return yield* keyPinService
          .answer({
            parsed,
            certPin: tlsInfo.certPin,
            remoteAddress: rawSocketRemoteAddress(request),
          })
          .pipe(
            Effect.flatMap((response) =>
              HttpServerResponse.json(response, {
                status: 200,
                headers: NO_STORE_HEADERS,
              }),
            ),
            Effect.catchTags({
              KeyPinBadRequestError: () =>
                Effect.succeed(
                  HttpServerResponse.text("Bad Request", {
                    status: 400,
                    headers: NO_STORE_HEADERS,
                  }),
                ),
              KeyPinUnauthorizedError: () =>
                Effect.succeed(
                  HttpServerResponse.text("Unauthorized", {
                    status: 401,
                    headers: NO_STORE_HEADERS,
                  }),
                ),
              KeyPinRateLimitedError: () =>
                Effect.succeed(
                  HttpServerResponse.text("Too Many Requests", {
                    status: 429,
                    headers: NO_STORE_HEADERS,
                  }),
                ),
              KeyPinInternalError: () =>
                Effect.succeed(
                  HttpServerResponse.text("Internal Server Error", {
                    status: 500,
                    headers: NO_STORE_HEADERS,
                  }),
                ),
            }),
          );
      }),
    );
  }),
);
