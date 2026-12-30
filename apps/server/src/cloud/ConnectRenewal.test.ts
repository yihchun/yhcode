import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientResponse from "effect/http/HttpClientResponse";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";

import * as ConnectRenewal from "../auth/ConnectRenewal.ts";
import * as EnvironmentAuth from "../auth/EnvironmentAuth.ts";
import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as SessionStore from "../auth/SessionStore.ts";
import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as ManagedPolicy from "../policy/ManagedPolicy.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as AccountSignIn from "./AccountSignIn.ts";
import * as CloudConnectRenewal from "./ConnectRenewal.ts";
import * as ManagedEndpointRuntime from "./ManagedEndpointRuntime.ts";

const DEVICE = "device-key";
const asked: Array<string> = [];

// YHcode has T3 Connect off, so no saved approval may let a device back in, and nothing is asked.
const layer = CloudConnectRenewal.layer.pipe(
  Layer.provideMerge(EnvironmentAuth.layer),
  Layer.provide([
    ManagedPolicy.layerTest(),
    SqlitePersistence.layerMemory,
    ServerEnvironment.layerIdentity,
    Layer.succeed(ManagedEndpointRuntime.CloudManagedEndpointRuntime, {
      applyConfig: () => Effect.die("unused"),
      readinessChanged: Stream.never,
      recoveryRequests: Stream.never,
      requestRecovery: () => Effect.void,
      restartConnector: () => Effect.succeed(false),
      tunnelConnected: Stream.never,
      tunnelWanted: Stream.never,
      withLinkStateLock: (effect) => effect,
      inspectConnector: Effect.sync(() => void asked.push("tunnel")).pipe(Effect.as(null)),
    }),
    Layer.succeed(AccountSignIn.AccountSignIn, {
      verify: () => Effect.sync(() => void asked.push("account")).pipe(Effect.as(Option.none())),
    }),
    Layer.succeed(
      HttpClient.HttpClient,
      HttpClient.make((request) =>
        Effect.sync(() => {
          asked.push("relay");
          return HttpClientResponse.fromWeb(request, new Response("", { status: 504 }));
        }),
      ),
    ),
  ]),
  Layer.provideMerge([ServerSecretStore.layer, ServerSettings.ServerSettingsService.layerTest()]),
  Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix: "yhcode-connect-renewal-" })),
  Layer.provide([NodeServices.layer, NodeCrypto.layer]),
);

it.effect("refuses to renew a T3 Connect session before asking anything", () =>
  Effect.gen(function* () {
    const sessions = yield* SessionStore.SessionStore;
    const { renew } = yield* ConnectRenewal.ConnectRenewal;
    const { token } = yield* sessions.issue({
      principal: { kind: "owner" },
      method: "dpop-access-token",
      proofKeyThumbprint: DEVICE,
      connectApproval: {
        approvedAt: yield* Effect.clockWith((clock) => clock.currentTimeMillis),
        signInId: "sign-in-1",
      },
    });
    const error = yield* renew({
      accessToken: token,
      accountToken: "live",
      proofKeyThumbprint: DEVICE,
      consumeProof: Effect.sync(() => void asked.push("proof")),
      requestMetadata: { deviceType: "mobile" },
    }).pipe(Effect.flip);
    expect(error).toMatchObject({
      _tag: "ServerAuthInvalidCredentialError",
      diagnostic: "T3 Connect is not allowed",
    });
    expect(asked).toEqual([]);
  }).pipe(Effect.provide(layer)),
);
