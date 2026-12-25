import {
  BearerConnectionTarget,
  PrimaryConnectionTarget,
  RelayConnectionTarget,
  SshConnectionTarget,
} from "@t3tools/client-runtime/connection";
import { EnvironmentId } from "@t3tools/contracts/baseSchemas";
import { getPairingTokenFromUrl } from "@t3tools/shared/remote";
import { expect, it } from "vite-plus/test";

import { collaboratorPairingLink } from "./collaboratorInvite";

const environmentId = EnvironmentId.make("env-host");
const bearer = new BearerConnectionTarget({ environmentId, label: "Host", connectionId: "route" });

it("puts the code on the direct address this device reached the host at", () => {
  const link = collaboratorPairingLink(
    { httpBaseUrl: "https://host.tailnet.ts.net:3773/?ignored=1", target: bearer },
    "PAIR-CODE",
  );
  expect(link).not.toBeNull();
  const url = new URL(link!);
  expect(url.origin).toBe("https://host.tailnet.ts.net:3773");
  expect(url.pathname).toBe("/pair");
  expect(url.search).toBe("");
  expect(getPairingTokenFromUrl(url)).toBe("PAIR-CODE");
});

it("accepts the primary route of a hosted web client", () => {
  const primary = new PrimaryConnectionTarget({
    environmentId,
    label: "Host",
    httpBaseUrl: "http://192.168.1.20:3773",
    wsBaseUrl: "ws://192.168.1.20:3773",
  });
  expect(
    collaboratorPairingLink({ httpBaseUrl: "http://192.168.1.20:3773", target: primary }, "C"),
  ).toMatch(/^http:\/\/192\.168\.1\.20:3773\/pair#/);
});

it("gives no link over T3 Connect, SSH or loopback, where a collaborator cannot follow", () => {
  const relay = new RelayConnectionTarget({ environmentId, label: "Host" });
  const ssh = new SshConnectionTarget({ environmentId, label: "Host", connectionId: "ssh" });
  expect(
    collaboratorPairingLink({ httpBaseUrl: "https://relay.example", target: relay }, "C"),
  ).toBeNull();
  expect(
    collaboratorPairingLink({ httpBaseUrl: "http://127.0.0.1:40123", target: ssh }, "C"),
  ).toBeNull();
  expect(
    collaboratorPairingLink({ httpBaseUrl: "http://localhost:3773", target: bearer }, "C"),
  ).toBeNull();
  expect(collaboratorPairingLink(null, "C")).toBeNull();
});
