import type { ConnectionTarget } from "@t3tools/client-runtime/connection";
import { isLocalLoopbackHost } from "@t3tools/shared/hostClassification";
import { setPairingTokenOnUrl } from "@t3tools/shared/remote";

/**
 * A pairing link a collaborator opens to sign in, built on the address this device reached the
 * host at. Collaborators connect directly, so a T3 Connect, SSH or loopback route gives no link
 * and the code is shared on its own.
 */
export function collaboratorPairingLink(
  connection: { readonly httpBaseUrl: string; readonly target: ConnectionTarget } | null,
  credential: string,
): string | null {
  if (connection === null) return null;
  const tag = connection.target._tag;
  if (tag !== "BearerConnectionTarget" && tag !== "PrimaryConnectionTarget") return null;
  let url: URL;
  try {
    url = new URL(connection.httpBaseUrl);
  } catch {
    return null;
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    isLocalLoopbackHost(url.hostname)
  ) {
    return null;
  }
  url.pathname = "/pair";
  url.search = "";
  return setPairingTokenOnUrl(url, credential).toString();
}
