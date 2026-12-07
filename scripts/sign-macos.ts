import { sign as signApplication, type SignOptions } from "@electron/osx-sign";

export default async function sign(options: SignOptions): Promise<void> {
  await signApplication({
    ...options,
    batchCodesignCalls: true,
    // Otherwise osx-sign embeds any *.provisionprofile it finds in the working directory.
    preEmbedProvisioningProfile: Boolean(options.provisioningProfile),
  });
}
