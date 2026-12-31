# Privacy and telemetry

YHcode is an unofficial fork with no telemetry service of its own. Telemetry is **Off** by default, and builds ship without an address to send usage events to: nothing is sent unless you set `T3CODE_TELEMETRY_HOST` to a server you choose and raise the level. T3 Connect, which carries the connection traces and mobile reports described below, is disabled. See the [YHcode privacy policy](https://github.com/yihchun/yhcode/blob/yihchun/PRIVACY.md).

In **Settings → General → Privacy & telemetry** on web or desktop choose a level. Usage events exclude prompts, replies, file contents and repository names.

- **Minimal** sends individual events with device and app details, provider, catalog model, permissions, tool names, outcomes, timings and token counts. Vendor lists can include early-access models. Custom names become labels. Connection diagnostics are on.
- **Full** adds filtered custom model names, sign-in type, enabled providers, changed setting names, tool counts, performance and automatic error reports. **Assume a custom name can identify your company or deployment.**
- **Off** (default) stops usage events, automatic error reports, connection diagnostics and agent feedback delivery. Queued events are dropped. In-flight requests can finish. Provider requests, update checks, mobile reports, local logs and your own exports have separate controls.

## Check other devices

Settings lists computers that differ from this device. Changes apply to connected, writable, unlocked hosts. Check which hosts accepted the change. Applying Full can immediately raise connected hosts on Minimal. Raising a host from Off needs confirmation. Reconnecting can lower a host's level if your choice is newer, never raise it.

Check offline or read-only hosts directly. Hosts that predate the three levels ignore your saved choice. To opt out, set `T3CODE_TELEMETRY_ENABLED=false` on those hosts.

## Environment variables and managed policies

Set `T3CODE_TELEMETRY_ENABLED=false` before starting a server. For a service put it in [`service.env`](./background-service.md#configure-the-service-environment) and run `yhcode service restart`. For desktop set it in your login shell or PowerShell profile and restart. For WSL set it in Windows user environment variables. Check that Settings shows a locked level.

Precedence, highest first:

1. [Managed policy](./managed-policy.md#other-capabilities) disabling telemetry
2. `DO_NOT_TRACK=1`
3. `T3CODE_TELEMETRY_ENABLED=false`
4. `T3CODE_TELEMETRY_TIER` (`off`, `minimal` or `full`, invalid values mean Off)
5. `T3CODE_TELEMETRY_ENABLED=true` (can override saved Off)
6. CI detection (Off), then saved choice

## Separate diagnostics

- On mobile disable **Send crash reports** and **Send connection traces** in **Settings → About YHcode → Diagnostics**. Host settings don't control these. Crash reports can include messages, stack traces and IDs. Review local reports before sharing.
- T3 Connect is disabled in YHcode, so nothing in this item is sent. In upstream T3 Code at Minimal and Full, Connect traces include timings, request paths, thread and environment IDs, session ID, version and error types. The relay sends traces and mobile reports to Axiom, with about 30 days' retention.
- **Settings → Sharing & access → Publish agent activity** shares project and thread titles, models and status with the T3 Connect relay for [phone alerts](./remote-access.md#mobile-notifications). It does nothing in YHcode, where T3 Connect is disabled.

## Your data

The upstream T3 Code project operates the services in this section. YHcode does not send to them by default.

Hashed IDs link installations, devices and Connect accounts over time. Turning telemetry off leaves previous data in place. T3 Code usage events go to `ingest.t3.codes/v2/events` and can reach PostHog. Older T3 Code builds also stored IP and location details. Usage events expire after five years plus cleanup time. Account and device links have no fixed expiry.

For data an upstream T3 Code install sent, email [privacy@t3.tools](mailto:privacy@t3.tools) to ask for a copy of your data or to delete it. Include:

- the contents of the `anonymous-id` file from each computer that ran T3 Code (`~/.t3/userdata/anonymous-id`),
- your T3 Connect account email, if you signed in.

These IDs are used to find your usage events. Mobile crash reports, connection traces and agent feedback reports do not carry these IDs, so those reports may not be found.

## Agent feedback

In **Settings → Maintenance → Agent feedback**, choose **Off** (default), **When I ask** or **Automatic**. Review redactions before approving. **Include the conversation** adds up to 16 KB of text. Automatic reports omit conversation and free-form text but can include tool names, error codes, provider and model. Reports stay local when telemetry is Off. Inspect them with `yhcode feedback list`.

## Export diagnostics to your own OpenTelemetry receiver

This sends traces, metrics, and logs to a receiver that you run. It is separate from YHcode telemetry, and Off does not stop it.

Open **Settings → Maintenance → Diagnostics** (per environment), enter OTLP HTTP endpoints (for example `http://localhost:4318/v1/traces`), save, and restart the server. Use **Test** to check the connection.

`T3CODE_OTLP_*_URL` and the standard `OTEL_EXPORTER_OTLP_*` variables override saved settings. For auth and protobuf, use `T3CODE_OTLP_HEADERS` / `T3CODE_OTLP_PROTOCOL=http/protobuf` or the standard `OTEL_EXPORTER_OTLP_*` equivalents.

Saved endpoints are sent without headers. For a receiver that needs auth headers, set its endpoint with `T3CODE_OTLP_*_URL` plus `T3CODE_OTLP_HEADERS`, or with `OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_EXPORTER_OTLP_<SIGNAL>_ENDPOINT` plus the matching `OTEL_EXPORTER_OTLP_[<SIGNAL>_]HEADERS`.
