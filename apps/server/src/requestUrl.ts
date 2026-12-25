import * as Option from "effect/Option";
import * as HttpServerRequest from "effect/http/HttpServerRequest";

import { isDirectTlsRequest } from "./tlsSniffer.ts";

/**
 * `HttpServerRequest.toURL` that honors `X-Forwarded-Proto: https` for TLS-terminating proxies,
 * while ensuring requests on a direct TLS socket keep their `http://` URL (pinned TLS sits below
 * HTTP so DPoP `htu`, OAuth metadata, and redirects match unchanged).
 */
export const requestUrl = (request: HttpServerRequest.HttpServerRequest): Option.Option<URL> =>
  HttpServerRequest.toURL(
    request.headers["x-forwarded-proto"] === "https"
      ? request.protocol !== "https"
        ? request.modify({ protocol: "https" })
        : request
      : isDirectTlsRequest(request)
        ? request.modify({ protocol: "http" })
        : request,
  );
