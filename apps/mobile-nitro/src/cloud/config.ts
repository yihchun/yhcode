// T3 Connect, Clerk cloud auth, and hosted relay endpoints are disabled in YHcode builds.
export const CLERK_PUBLISHABLE_KEY: string | null = null;
export const CLERK_RELAY_JWT_TEMPLATE: string | null = null;
export const RELAY_URL: string | null = null;

export function hasCloudPublicConfig(): boolean {
  return false;
}
