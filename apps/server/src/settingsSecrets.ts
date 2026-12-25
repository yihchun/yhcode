import { EasDeviceHostConfig, SimlockDeviceHostConfig } from "@t3tools/contracts/device";
import type {
  ProviderInstanceConfig,
  ProviderInstanceId,
} from "@t3tools/contracts/providerInstance";
import {
  AntigravitySettings,
  ClaudeSettings,
  CloudSpeechCredentials,
  CodexSettings,
  TextGeneratorConfig,
  UsageLimitSourceConfig,
  secretSettingsFields,
  type ServerSettings,
} from "@t3tools/contracts/settings";
import {
  type SettingsSecretValue,
  isSecretReference,
} from "@t3tools/contracts/settingsSecretValue";
import type { UsageLimitSourceId } from "@t3tools/contracts/usageLimitSourceId";
import * as Predicate from "effect/Predicate";
import { acpRegistryClient } from "@t3tools/provider-acp-registry/client";
import { cursorClient } from "@t3tools/provider-cursor/client";
import { kiroClient } from "@t3tools/provider-kiro/client";
import { museClient } from "@t3tools/provider-muse/client";
import { openCodeClient } from "@t3tools/provider-opencode/client";
import { piClient } from "@t3tools/provider-pi/client";
import {
  readSecretFieldValues,
  SOURCE_CONTROL_HOST_SECRET_FIELDS,
  sourceControlHostSecretName,
  writeSecretFieldValues,
} from "./sourceControl/sourceControlHostSecrets.ts";

export const SECRET_REDACTED = "\u2022\u2022\u2022\u2022\u2022\u2022";

const providerSecretFields = new Map([
  ["codex", secretSettingsFields(CodexSettings)],
  ["claudeAgent", secretSettingsFields(ClaudeSettings)],
  ["antigravity", secretSettingsFields(AntigravitySettings)],
  ...[cursorClient, kiroClient, museClient, openCodeClient, piClient, acpRegistryClient].map(
    (definition) =>
      [definition.driverKind, secretSettingsFields(definition.settingsSchema)] as const,
  ),
]);
const usageLimitSecretFields = secretSettingsFields(UsageLimitSourceConfig);
const textGeneratorSecretFields = secretSettingsFields(TextGeneratorConfig);
const voiceSecretFields = secretSettingsFields(CloudSpeechCredentials);
const easDeviceHostSecretFields = secretSettingsFields(EasDeviceHostConfig);
const simlockDeviceHostSecretFields = secretSettingsFields(SimlockDeviceHostConfig);
const encode = (value: string) => Buffer.from(value, "utf8").toString("base64url");

export interface SettingsSecret {
  readonly secretName: string;
  readonly kind: "field" | "environment";
  readonly value: string;
  readonly redacted: boolean;
  readonly sensitive: boolean;
  readonly providerInstanceId?: string;
  readonly environmentVariable?: string;
}

type SecretValue = Pick<SettingsSecret, "value" | "redacted">;
type SecretSlotName = (field: string, serverHost: string | null) => string;
type SecretFieldsMapper = (
  fields: Readonly<Record<string, unknown>>,
  secretFields: ReadonlyArray<string>,
  name: SecretSlotName,
) => Record<string, unknown>;
type ProviderEnvironment = NonNullable<ProviderInstanceConfig["environment"]>;

export function mapSettingsSecrets(
  settings: ServerSettings,
  map: (secret: SettingsSecret) => SecretValue,
): ServerSettings {
  const mapFields: SecretFieldsMapper = (fields, secretFields, name) => {
    const next = { ...fields };
    for (const field of secretFields) {
      if (!(field in next) || isSecretReference(next[field])) continue;
      next[field] = writeSecretFieldValues(
        next[field],
        readSecretFieldValues(next[field]).map(([serverHost, value]) => {
          const result = map({
            secretName: name(field, serverHost),
            kind: "field",
            value,
            redacted: value === SECRET_REDACTED,
            sensitive: true,
          });
          return [serverHost, result.redacted ? SECRET_REDACTED : result.value] as const;
        }),
      );
    }
    return next;
  };

  return mapSecretFieldGroups(settings, mapFields, (instanceId, environment) =>
    environment.map((variable) => {
      const { valueRedacted: _omit, ...rest } = variable;
      // A secret reference is not itself secret; storage sees the value cleared.
      const reference = typeof variable.value === "string" ? undefined : variable.value;
      const result = map({
        secretName: `provider-env-${encode(instanceId)}-${encode(variable.name)}`,
        kind: "environment",
        value: typeof variable.value === "string" ? variable.value : "",
        redacted: reference === undefined && variable.valueRedacted === true,
        sensitive: variable.sensitive,
        providerInstanceId: instanceId,
        environmentVariable: variable.name,
      });
      if (reference !== undefined) return { ...rest, value: reference };
      return {
        ...rest,
        value: result.value,
        ...(result.redacted ? { valueRedacted: true } : {}),
      };
    }),
  );
}

/**
 * Maps each value a secret field holds, literal or reference, with the secret name of its slot.
 * Provider environment variables are left as they are.
 */
export function mapSettingsSecretValues(
  settings: ServerSettings,
  map: (value: SettingsSecretValue, secretName: string) => SettingsSecretValue,
): ServerSettings {
  const mapValue = (value: unknown, secretName: string) =>
    typeof value === "string" || isSecretReference(value) ? map(value, secretName) : value;
  return mapSecretFieldGroups(settings, (fields, secretFields, name) => {
    const next = { ...fields };
    for (const field of secretFields) {
      if (!(field in next)) continue;
      const value = next[field];
      next[field] =
        value !== null &&
        typeof value === "object" &&
        !Array.isArray(value) &&
        !isSecretReference(value)
          ? Object.fromEntries(
              Object.entries(value).map(([serverHost, entry]) => [
                serverHost,
                mapValue(entry, name(field, serverHost.trim().toLowerCase())),
              ]),
            )
          : mapValue(value, name(field, null));
    }
    return next;
  });
}

function mapSecretFieldGroups(
  settings: ServerSettings,
  mapFields: SecretFieldsMapper,
  mapEnvironment: (instanceId: string, environment: ProviderEnvironment) => ProviderEnvironment = (
    _instanceId,
    environment,
  ) => environment,
): ServerSettings {
  const providerInstances = Object.fromEntries(
    Object.entries(settings.providerInstances).map(([instanceId, instance]) => {
      const config = instance.config;
      return [
        instanceId,
        {
          ...instance,
          ...(config !== null && typeof config === "object" && !Array.isArray(config)
            ? {
                config: mapFields(
                  config as Record<string, unknown>,
                  providerSecretFields.get(instance.driver) ?? [],
                  (field, serverHost) =>
                    `provider-config-${encode(instanceId)}-${encode(instance.driver)}-${encode(field)}` +
                    (serverHost === null ? "" : `-${encode(serverHost)}`),
                ),
              }
            : {}),
          ...(instance.environment
            ? { environment: mapEnvironment(instanceId, instance.environment) }
            : {}),
        },
      ];
    }),
  );

  const sourceControlHosts = Object.fromEntries(
    Object.entries(settings.sourceControlHosts).map(([kind, fields]) => [
      kind,
      mapFields(fields, SOURCE_CONTROL_HOST_SECRET_FIELDS.get(kind) ?? [], (field, serverHost) =>
        sourceControlHostSecretName({ kind, field, serverHost }),
      ),
    ]),
  ) as ServerSettings["sourceControlHosts"];

  const usageLimitSources = Object.fromEntries(
    Object.entries(settings.usageLimitSources).map(([id, source]) => [
      id,
      mapFields(
        source,
        usageLimitSecretFields,
        (field, serverHost) =>
          `usage-limit-source-${encode(id)}` +
          (field === "managementKey" && serverHost === null
            ? ""
            : `-${encode(field)}${serverHost === null ? "" : `-${encode(serverHost)}`}`),
      ),
    ]),
  ) as ServerSettings["usageLimitSources"];

  const textGenerators = Object.fromEntries(
    Object.entries(settings.textGenerators).map(([id, generator]) => [
      id,
      mapFields(
        generator,
        textGeneratorSecretFields,
        (field, serverHost) =>
          `text-generator-${encode(id)}-${encode(field)}` +
          (serverHost === null ? "" : `-${encode(serverHost)}`),
      ),
    ]),
  ) as ServerSettings["textGenerators"];

  const easDeviceHosts = settings.easDeviceHosts.map(
    (host) =>
      mapFields(
        host,
        easDeviceHostSecretFields,
        (field, serverHost) =>
          `device-host-${encode(host.id)}-${encode(field)}` +
          (serverHost === null ? "" : `-${encode(serverHost)}`),
      ) as EasDeviceHostConfig,
  );

  // Its own prefix: an Expo and a Simlock host may share an id.
  const simlockDeviceHosts = settings.simlockDeviceHosts.map(
    (host) =>
      mapFields(
        host,
        simlockDeviceHostSecretFields,
        (field, serverHost) =>
          `simlock-device-host-${encode(host.id)}-${encode(field)}` +
          (serverHost === null ? "" : `-${encode(serverHost)}`),
      ) as SimlockDeviceHostConfig,
  );

  return {
    ...settings,
    cloudSpeechCredentials: mapFields(
      settings.cloudSpeechCredentials,
      voiceSecretFields,
      (provider) => `voice-cloud-${provider}`,
    ) as ServerSettings["cloudSpeechCredentials"],
    providerInstances,
    sourceControlHosts,
    usageLimitSources,
    textGenerators,
    easDeviceHosts,
    simlockDeviceHosts,
  };
}

/**
 * `next` with every secret reference to a secret provider that `current` has and `next` dropped
 * unset: a credential field becomes empty, and a provider variable holding one is removed.
 */
export function withoutRemovedSecretProviderReferences(
  current: ServerSettings,
  next: ServerSettings,
): ServerSettings {
  const removed = new Set(
    Object.keys(current.secretProviders).filter((id) => !Object.hasOwn(next.secretProviders, id)),
  );
  if (removed.size === 0) return next;
  const isRemoved = (value: unknown) => isSecretReference(value) && removed.has(value.provider);
  const fields = mapSettingsSecretValues(next, (value) => (isRemoved(value) ? "" : value));
  return {
    ...fields,
    providerInstances: Object.fromEntries(
      Object.entries(fields.providerInstances).map(([instanceId, instance]) => [
        instanceId,
        instance.environment?.some((variable) => isRemoved(variable.value))
          ? {
              ...instance,
              environment: instance.environment.filter((variable) => !isRemoved(variable.value)),
            }
          : instance,
      ]),
    ),
  };
}

/** A URL in the form two spellings of one address share: `URL` normalization, no trailing slash on the path. */
const destination = (url: unknown) => {
  if (typeof url !== "string" || !URL.canParse(url)) return url;
  const parsed = new URL(url);
  parsed.pathname = parsed.pathname.replace(/\/+$/, "");
  return parsed.href;
};

/** Per provider driver, the config field holding a secret and the one naming where it is sent. */
const providerSecretDestinations = new Map<string, readonly [secret: string, url: string]>([
  [openCodeClient.driverKind, ["serverPassword", "serverUrl"]],
]);

/**
 * `next` with a kept secret cleared when the address it is sent to changed: a saved secret goes
 * only to the address it was saved for. A newly entered secret stays.
 */
export function withoutRedirectedSecrets(
  current: ServerSettings,
  next: ServerSettings,
): ServerSettings {
  const kept = (secret: unknown, saved: unknown) =>
    secret === SECRET_REDACTED ||
    (isSecretReference(secret) &&
      isSecretReference(saved) &&
      secret.provider === saved.provider &&
      secret.reference === saved.reference);
  const rebound = <T extends object>(
    entry: T,
    previous: object | null | undefined,
    secret: string,
    url: string,
  ): T => {
    if (previous === null || previous === undefined) return entry;
    const fields = entry as Readonly<Record<string, unknown>>;
    const saved = previous as Readonly<Record<string, unknown>>;
    return destination(saved[url]) !== destination(fields[url]) &&
      kept(fields[secret], saved[secret])
      ? { ...entry, [secret]: "" }
      : entry;
  };
  const simlockHosts = new Map(current.simlockDeviceHosts.map((host) => [host.id, host]));
  return {
    ...next,
    providerInstances: Object.fromEntries(
      Object.entries(next.providerInstances).map(([instanceId, instance]) => {
        const fields = providerSecretDestinations.get(instance.driver);
        const previous = current.providerInstances[instanceId as ProviderInstanceId];
        return [
          instanceId,
          fields !== undefined &&
          previous?.driver === instance.driver &&
          Predicate.isObject(instance.config) &&
          Predicate.isObject(previous.config)
            ? { ...instance, config: rebound(instance.config, previous.config, ...fields) }
            : instance,
        ];
      }),
    ) as ServerSettings["providerInstances"],
    usageLimitSources: Object.fromEntries(
      Object.entries(next.usageLimitSources).map(([id, source]) => [
        id,
        rebound(
          source,
          current.usageLimitSources[id as UsageLimitSourceId],
          "managementKey",
          "url",
        ),
      ]),
    ) as ServerSettings["usageLimitSources"],
    textGenerators: Object.fromEntries(
      Object.entries(next.textGenerators).map(([id, generator]) => [
        id,
        rebound(generator, current.textGenerators[id as ProviderInstanceId], "apiKey", "baseUrl"),
      ]),
    ) as ServerSettings["textGenerators"],
    simlockDeviceHosts: next.simlockDeviceHosts.map((host) =>
      rebound(host, simlockHosts.get(host.id), "agentToken", "gatewayUrl"),
    ),
  };
}

const ALL_PROVIDER_SECRET_FIELDS = [...new Set([...providerSecretFields.values()].flat())];
const ALL_SOURCE_CONTROL_SECRET_FIELDS = [
  ...new Set([...SOURCE_CONTROL_HOST_SECRET_FIELDS.values()].flat()),
];

const blankRawSecretFieldValue = (value: unknown): unknown => {
  if (typeof value === "string") return "";
  if (isSecretReference(value)) return "";
  if (Predicate.isObject(value) && !Array.isArray(value)) {
    return Object.fromEntries(
      Object.entries(value).map(([host, entry]) => [
        host,
        typeof entry === "string" || isSecretReference(entry) ? "" : entry,
      ]),
    );
  }
  return value;
};

const blankRawSecretFields = (
  record: Readonly<Record<string, unknown>>,
  fields: ReadonlyArray<string>,
): Record<string, unknown> => {
  const next = { ...record };
  for (const field of fields) {
    if (field in next) {
      next[field] = blankRawSecretFieldValue(next[field]);
    }
  }
  return next;
};

const blankRawEnvArray = (variables: unknown): unknown => {
  if (!Array.isArray(variables)) return variables;
  return variables.map((entry) => {
    if (!Predicate.isObject(entry) || Array.isArray(entry)) return entry;
    const variable = entry as Record<string, unknown>;
    const hasSecretRef =
      ("secret" in variable && variable.secret !== undefined) || isSecretReference(variable.value);
    if (variable.sensitive !== true && !hasSecretRef) return variable;
    const { valueRedacted: _omitRedacted, secret: _omitSecret, ...rest } = variable;
    return { ...rest, value: "" };
  });
};

const blankRawMcpServers = (servers: unknown): unknown => {
  if (!Predicate.isObject(servers) || Array.isArray(servers)) return servers;
  return Object.fromEntries(
    Object.entries(servers).map(([name, rawEntry]) => {
      if (!Predicate.isObject(rawEntry) || Array.isArray(rawEntry)) return [name, rawEntry];
      const entry = { ...(rawEntry as Record<string, unknown>) };
      if (Predicate.isObject(entry.transport) && !Array.isArray(entry.transport)) {
        const transport = { ...(entry.transport as Record<string, unknown>) };
        if ("env" in transport) transport.env = blankRawEnvArray(transport.env);
        if ("headers" in transport) transport.headers = blankRawEnvArray(transport.headers);
        if (Predicate.isObject(transport.oauth) && !Array.isArray(transport.oauth)) {
          const oauth = { ...(transport.oauth as Record<string, unknown>) };
          if ("clientSecret" in oauth) {
            if (isSecretReference(oauth.clientSecret)) {
              oauth.clientSecret = "";
            } else if (
              Predicate.isObject(oauth.clientSecret) &&
              !Array.isArray(oauth.clientSecret)
            ) {
              const {
                valueRedacted: _omitRedacted,
                secret: _omitSecret,
                ...restSecret
              } = oauth.clientSecret as Record<string, unknown>;
              oauth.clientSecret = { ...restSecret, value: "" };
            } else {
              oauth.clientSecret = "";
            }
          }
          transport.oauth = oauth;
        }
        entry.transport = transport;
      } else {
        // Hand-edited snippet shape (`{ command, env }` or `{ url, headers, oauth }`): every env/header/clientSecret counts as secret.
        if (Predicate.isObject(entry.env) && !Array.isArray(entry.env)) {
          entry.env = Object.fromEntries(Object.entries(entry.env).map(([k]) => [k, ""]));
        } else if (Array.isArray(entry.env)) {
          entry.env = blankRawEnvArray(entry.env);
        }
        if (Predicate.isObject(entry.headers) && !Array.isArray(entry.headers)) {
          entry.headers = Object.fromEntries(Object.entries(entry.headers).map(([k]) => [k, ""]));
        } else if (Array.isArray(entry.headers)) {
          entry.headers = blankRawEnvArray(entry.headers);
        }
        if (Predicate.isObject(entry.oauth) && !Array.isArray(entry.oauth)) {
          const oauth = { ...(entry.oauth as Record<string, unknown>) };
          if ("clientSecret" in oauth) oauth.clientSecret = "";
          entry.oauth = oauth;
        }
      }
      return [name, entry];
    }),
  );
};

/**
 * Removes inline credentials, secret references, secret provider configs, and legacy token blocks
 * from raw persisted `settings.json` before copying it between installations.
 */
export function stripInlineSecretsFromRawSettings(
  raw: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...raw };
  delete copy.secretProviders;
  delete copy.github;
  delete copy.bitbucket;

  if (Predicate.isObject(copy.providerInstances) && !Array.isArray(copy.providerInstances)) {
    copy.providerInstances = Object.fromEntries(
      Object.entries(copy.providerInstances).map(([instanceId, rawInstance]) => {
        if (!Predicate.isObject(rawInstance) || Array.isArray(rawInstance)) {
          return [instanceId, rawInstance];
        }
        const instance = { ...(rawInstance as Record<string, unknown>) };
        const driver = typeof instance.driver === "string" ? instance.driver : undefined;
        const fields =
          (driver !== undefined ? providerSecretFields.get(driver) : undefined) ??
          ALL_PROVIDER_SECRET_FIELDS;
        if (Predicate.isObject(instance.config) && !Array.isArray(instance.config)) {
          instance.config = blankRawSecretFields(
            instance.config as Record<string, unknown>,
            fields,
          );
        }
        if ("environment" in instance) {
          instance.environment = blankRawEnvArray(instance.environment);
        }
        return [instanceId, instance];
      }),
    );
  }

  if (Predicate.isObject(copy.providers) && !Array.isArray(copy.providers)) {
    copy.providers = Object.fromEntries(
      Object.entries(copy.providers).map(([driver, rawConfig]) => [
        driver,
        Predicate.isObject(rawConfig) && !Array.isArray(rawConfig)
          ? blankRawSecretFields(
              rawConfig as Record<string, unknown>,
              providerSecretFields.get(driver) ?? ALL_PROVIDER_SECRET_FIELDS,
            )
          : rawConfig,
      ]),
    );
  }

  if (Predicate.isObject(copy.sourceControlHosts) && !Array.isArray(copy.sourceControlHosts)) {
    copy.sourceControlHosts = Object.fromEntries(
      Object.entries(copy.sourceControlHosts).map(([kind, rawFields]) => [
        kind,
        Predicate.isObject(rawFields) && !Array.isArray(rawFields)
          ? blankRawSecretFields(
              rawFields as Record<string, unknown>,
              SOURCE_CONTROL_HOST_SECRET_FIELDS.get(kind) ?? ALL_SOURCE_CONTROL_SECRET_FIELDS,
            )
          : rawFields,
      ]),
    );
  }

  if (Predicate.isObject(copy.usageLimitSources) && !Array.isArray(copy.usageLimitSources)) {
    copy.usageLimitSources = Object.fromEntries(
      Object.entries(copy.usageLimitSources).map(([id, rawSource]) => [
        id,
        Predicate.isObject(rawSource) && !Array.isArray(rawSource)
          ? blankRawSecretFields(rawSource as Record<string, unknown>, usageLimitSecretFields)
          : rawSource,
      ]),
    );
  }

  if (Predicate.isObject(copy.textGenerators) && !Array.isArray(copy.textGenerators)) {
    copy.textGenerators = Object.fromEntries(
      Object.entries(copy.textGenerators).map(([id, rawGenerator]) => [
        id,
        Predicate.isObject(rawGenerator) && !Array.isArray(rawGenerator)
          ? blankRawSecretFields(rawGenerator as Record<string, unknown>, textGeneratorSecretFields)
          : rawGenerator,
      ]),
    );
  }

  if (
    Predicate.isObject(copy.cloudSpeechCredentials) &&
    !Array.isArray(copy.cloudSpeechCredentials)
  ) {
    copy.cloudSpeechCredentials = blankRawSecretFields(
      copy.cloudSpeechCredentials as Record<string, unknown>,
      voiceSecretFields,
    );
  }

  if (Array.isArray(copy.easDeviceHosts)) {
    copy.easDeviceHosts = copy.easDeviceHosts.map((host) =>
      Predicate.isObject(host) && !Array.isArray(host)
        ? blankRawSecretFields(host as Record<string, unknown>, easDeviceHostSecretFields)
        : host,
    );
  }

  if (Array.isArray(copy.simlockDeviceHosts)) {
    copy.simlockDeviceHosts = copy.simlockDeviceHosts.map((host) =>
      Predicate.isObject(host) && !Array.isArray(host)
        ? blankRawSecretFields(host as Record<string, unknown>, simlockDeviceHostSecretFields)
        : host,
    );
  }

  if ("mcpServers" in copy) {
    copy.mcpServers = blankRawMcpServers(copy.mcpServers);
  }

  if (
    Predicate.isObject(copy.projectSettingsOverrides) &&
    !Array.isArray(copy.projectSettingsOverrides)
  ) {
    copy.projectSettingsOverrides = Object.fromEntries(
      Object.entries(copy.projectSettingsOverrides).map(([projectId, rawOverride]) => {
        if (!Predicate.isObject(rawOverride) || Array.isArray(rawOverride)) {
          return [projectId, rawOverride];
        }
        const override = { ...(rawOverride as Record<string, unknown>) };
        if ("mcpServers" in override) {
          override.mcpServers = blankRawMcpServers(override.mcpServers);
        }
        return [projectId, override];
      }),
    );
  }

  return copy;
}
