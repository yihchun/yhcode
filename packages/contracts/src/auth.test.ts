import { describe, expect, it } from "vite-plus/test";
import * as Schema from "effect/Schema";

import {
  AuthEnvironmentScopes,
  AuthEnvironmentScope,
  authScopeRequiredResponse,
  AuthGrantScopes,
  AuthStandardClientScopes,
  authScopeResponse,
  AuthSessionState,
  classifyPairingCodePolicy,
  formatPairingCode,
  normalizePairingCode,
  parseMcpApprovalCode,
  sessionGrantsScope,
} from "./auth.ts";
import { EnvironmentAuthInvalidError } from "./environmentHttp.ts";

describe("authorization grants", () => {
  it("decodes legacy review credentials without offering them in new grants", () => {
    const decodeAuthEnvironmentScopes = Schema.decodeSync(AuthEnvironmentScopes);

    expect(decodeAuthEnvironmentScopes(["review:write"])).toEqual(["review:write"]);
    const decodeAuthGrantScopes = Schema.decodeUnknownSync(AuthGrantScopes);

    expect(() => decodeAuthGrantScopes(["review:write"])).toThrow();
    expect(AuthStandardClientScopes).not.toContain("review:write");
  });

  // Keep the pre-granular vocabulary frozen to expose compatibility regressions.
  const oldScopes = Schema.Array(
    Schema.Literals([
      "orchestration:read",
      "orchestration:operate",
      "terminal:operate",
      "review:write",
      "access:read",
      "access:write",
      "relay:read",
      "relay:write",
    ]),
  );

  const decodeOldScopes = Schema.decodeUnknownSync(oldScopes);

  it.each(AuthEnvironmentScope.literals)(
    "keeps %s permission errors decodable by old clients",
    (scope) => {
      const response = authScopeRequiredResponse(scope);
      expect(decodeOldScopes([response.requiredScope])).toEqual([response.requiredScope]);
      expect(response.requiredPermission).toBe(scope);
    },
  );

  it("keeps old clients able to decode grants with new permissions", () => {
    const response = authScopeResponse(AuthStandardClientScopes);
    expect(decodeOldScopes(response.scopes)).toEqual(response.scopes);
    expect(response.permissions).toEqual(AuthStandardClientScopes);
    expect(response.scopes).not.toContain("filesystem:read");
  });

  it("ignores unknown response permissions without falling back to broader scopes", () => {
    const decodeAuthSessionState = Schema.decodeUnknownSync(AuthSessionState);

    const session = decodeAuthSessionState({
      authenticated: true,
      auth: {
        policy: "loopback-browser",
        bootstrapMethods: [],
        sessionMethods: [],
        sessionCookieName: "session",
      },
      scopes: ["orchestration:operate"],
      permissions: ["future:permission"],
    });
    expect(session.permissions).toEqual([]);
    expect(sessionGrantsScope(session, "orchestration:operate")).toBe(false);
    expect(sessionGrantsScope(session, "settings:write")).toBe(false);
  });

  it.each([
    {
      label: "exact permissions over the legacy presentation",
      session: {
        authenticated: true,
        scopes: ["orchestration:operate"],
        permissions: ["filesystem:read"],
      },
      scope: "settings:write",
      expected: false,
    },
    {
      label: "a permission absent from the legacy presentation",
      session: { authenticated: true, scopes: [], permissions: ["filesystem:read"] },
      scope: "filesystem:read",
      expected: true,
    },

    {
      label: "the parent on a server that predates the split",
      session: { authenticated: true, scopes: ["orchestration:operate"], auth: {} },
      scope: "settings:write",
      expected: true,
    },
    {
      label: "only the exact scope on a server that knows the split",
      session: {
        authenticated: true,
        scopes: ["orchestration:operate"],
        auth: { serverUpdateScope: "environment:maintain" },
      },
      scope: "settings:write",
      expected: false,
    },
    {
      label: "the exact scope regardless of server version",
      session: { authenticated: true, scopes: ["settings:write"], auth: {} },
      scope: "settings:write",
      expected: true,
    },
    {
      label: "nothing for an unauthenticated session",
      session: { authenticated: false, scopes: ["orchestration:operate"], auth: {} },
      scope: "settings:write",
      expected: false,
    },
    {
      label: "no parent for scopes that were never split",
      session: { authenticated: true, scopes: ["orchestration:operate"], auth: {} },
      scope: "access:write",
      expected: false,
    },
  ] as const)("sessionGrantsScope accepts $label", ({ session, scope, expected }) => {
    expect(sessionGrantsScope(session, scope)).toBe(expected);
  });

  it("keeps auth invalid credential failure reasons forward- and backward-compatible", () => {
    const codec = Schema.toCodecJson(EnvironmentAuthInvalidError);
    const expired = new EnvironmentAuthInvalidError({
      code: "auth_invalid",
      reason: "invalid_credential",
      credentialFailureReason: "session_expired",
      traceId: "trace-1",
    });
    const encoded = Schema.encodeSync(codec)(expired);
    expect(encoded).toMatchObject({
      code: "auth_invalid",
      reason: "invalid_credential",
      credentialFailureReason: "session_expired",
    });
    expect(Schema.decodeSync(codec)(encoded).credentialFailureReason).toBe("session_expired");
    expect(
      Schema.decodeSync(codec)({
        _tag: "EnvironmentAuthInvalidError",
        code: "auth_invalid",
        reason: "invalid_credential",
        traceId: "trace-old",
      }).credentialFailureReason,
    ).toBeUndefined();
    expect(
      Schema.decodeSync(codec)({
        _tag: "EnvironmentAuthInvalidError",
        code: "auth_invalid",
        reason: "invalid_credential",
        credentialFailureReason: "future_reason",
        traceId: "trace-future",
      }).credentialFailureReason,
    ).toBeUndefined();
  });
});

describe("pairing code parsing and transport policy", () => {
  const code12 = "Q8RZ3NWD5KTC";
  const code20 = "ABCDEFGHJKLMNPQRSTUV";
  const code28 = "ABCDEFGHJKLMNPQRSTUVWXYZ2345";

  it("normalizes 12-, 20-, and 28-character codes with optional dashes and case", () => {
    expect(normalizePairingCode("q8rz-3nwd-5ktc")).toEqual({
      normalized: code12,
      token: code12,
      tokenLength: 12,
    });
    expect(normalizePairingCode("abcd-efgh-jklm-npqr-stuv")).toEqual({
      normalized: code20,
      token: code20,
      tokenLength: 20,
    });
    expect(normalizePairingCode("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345")).toEqual({
      normalized: code28,
      token: code28,
      tokenLength: 28,
    });
    expect(normalizePairingCode("ABCD-EFGH-JKLM-NPQR")).toBeUndefined();
    expect(normalizePairingCode("0000-1111-OOOO-IIII-2345")).toBeUndefined();
    // Random 20/28-char unprefixed codes whose first group spells READ or FULL must still parse.
    expect(normalizePairingCode("FULL-ABCD-EFGH-JKLM-NPQR")).toEqual({
      normalized: "FULLABCDEFGHJKLMNPQR",
      token: "FULLABCDEFGHJKLMNPQR",
      tokenLength: 20,
    });
    expect(normalizePairingCode("READ-ABCD-EFGH-JKLM-NPQR-STUV-WXYZ")).toEqual({
      normalized: "READABCDEFGHJKLMNPQRSTUVWXYZ",
      token: "READABCDEFGHJKLMNPQRSTUVWXYZ",
      tokenLength: 28,
    });
    expect(classifyPairingCodePolicy("FULL-ABCD-EFGH-JKLM-NPQR")).toBe("require-pin");
    expect(classifyPairingCodePolicy("READ-ABCD-EFGH-JKLM-NPQR-STUV-WXYZ")).toBe("require-pin");
  });

  it("preserves MCP approval prefixes while stripping token dashes across 12/20/28 lengths", () => {
    expect(parseMcpApprovalCode(`auto-${code12.toLowerCase()}`)).toEqual({
      access: "auto",
      code: `AUTO-${code12}`,
    });
    expect(parseMcpApprovalCode("full-abcd-efgh-jklm-npqr-stuv")).toEqual({
      access: "full-access",
      code: `FULL-${code20}`,
    });
    expect(parseMcpApprovalCode("READ-ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345")).toEqual({
      access: "read-only",
      code: `READ-${code28}`,
    });
    expect(normalizePairingCode("edits-abcd-efgh-jklm-npqr-stuv")).toEqual({
      normalized: `EDITS-${code20}`,
      token: code20,
      tokenLength: 20,
      access: "auto-accept-edits",
    });
  });

  it("formats codes into 4-character dash groups while preserving MCP prefixes", () => {
    expect(formatPairingCode(code20)).toBe("ABCD-EFGH-JKLM-NPQR-STUV");
    expect(formatPairingCode(`FULL-${code20}`)).toBe("FULL-ABCD-EFGH-JKLM-NPQR-STUV");
    expect(formatPairingCode(code28)).toBe("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345");
    expect(formatPairingCode("reusable-dev-token-that-is-32-chars-long")).toBe(
      "reusable-dev-token-that-is-32-chars-long",
    );
  });

  it("classifies transport policy strictly from the random token length", () => {
    expect(classifyPairingCodePolicy(code12)).toBe("legacy-plaintext");
    expect(classifyPairingCodePolicy(`AUTO-${code12}`)).toBe("legacy-plaintext");
    expect(classifyPairingCodePolicy("abcd-efgh-jklm-npqr-stuv")).toBe("require-pin");
    expect(classifyPairingCodePolicy(`FULL-${code20}`)).toBe("require-pin");
    expect(classifyPairingCodePolicy(code28)).toBe("require-pin");
    expect(classifyPairingCodePolicy("a".repeat(32))).toBe("other");
  });
});
