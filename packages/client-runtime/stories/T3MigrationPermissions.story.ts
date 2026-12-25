import {
  AuthAccessWriteScope,
  AuthEnvironmentMaintainScope,
  AuthOrchestrationOperateScope,
  AuthOrchestrationReadScope,
  AuthProvidersManageScope,
  AuthSettingsWriteScope,
  type AuthEnvironmentScope,
} from "@t3tools/contracts/auth";
import { WS_METHODS } from "@t3tools/contracts/rpc";
import { describe, it } from "@effect/vitest";

import * as Story from "../testkit/story/Story.ts";

const { Commands } = Story;

const CASES: ReadonlyArray<{
  readonly method: string;
  readonly scopes: ReadonlyArray<AuthEnvironmentScope>;
}> = [
  {
    method: WS_METHODS.serverImportFromT3,
    scopes: [
      AuthEnvironmentMaintainScope,
      AuthSettingsWriteScope,
      AuthOrchestrationOperateScope,
      AuthProvidersManageScope,
      AuthAccessWriteScope,
    ],
  },
  {
    method: WS_METHODS.serverExportToT3,
    scopes: [AuthEnvironmentMaintainScope, AuthOrchestrationReadScope],
  },
];

describe("Spec: T3 Code migration command permissions", () => {
  it.effect.each(CASES)("requires every grant in $scopes for $method", ({ method, scopes }) => {
    const target = Commands.host("target", { label: "Target Host" });
    return Story.make({ name: `t3-migration-permissions-${method}`, hosts: [target] })(
      Commands.connect(target),
      Commands.grant(target, []),
      Commands.expectDenied(target, method),
      ...scopes.flatMap((missing) => [
        Commands.grant(
          target,
          scopes.filter((scope) => scope !== missing),
        ),
        Commands.expectDenied(target, method),
      ]),
      Commands.grant(target, scopes),
      Commands.expectAllowed(target, method),
    );
  });
});
