import { z } from "zod";

export const totpCodeSchema = z
  .string()
  .transform((v) => v.replace(/\s+/g, ""))
  .pipe(z.string().regex(/^\d{6}$/, "Enter the 6-digit code"));

export const mfaCodeSchema = z.object({ code: totpCodeSchema });
export type MfaCodeInput = z.input<typeof mfaCodeSchema>;

export const recoveryCodeSchema = z.object({
  recovery_code: z.string().trim().min(8, "Enter a recovery code"),
});
export type RecoveryCodeInput = z.infer<typeof recoveryCodeSchema>;

export const disableMfaSchema = z.object({
  password: z.string().min(1, "Password is required"),
  code: totpCodeSchema,
});
export type DisableMfaInput = z.input<typeof disableMfaSchema>;
