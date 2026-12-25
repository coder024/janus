import { browserSupportsWebAuthn, startAuthentication, startRegistration, WebAuthnError } from "@simplewebauthn/browser";
import { post, type Step } from "./api";

export const passkeysSupported = () => browserSupportsWebAuthn();

/** Turns the browser's WebAuthn errors into something a person can act on. null: they cancelled, say nothing. */
export function passkeyMessage(e: unknown): string | null {
  if (e instanceof WebAuthnError) {
    if (e.code === "ERROR_CEREMONY_ABORTED") return null;
    if (e.code === "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED") return "This device already has a passkey for your account.";
  }
  if (e instanceof Error && e.name === "NotAllowedError") return null;
  return "Your device couldn't use a passkey just now. Try again, or use another way.";
}

/** Signs in with a passkey, or confirms the second step with one. */
export async function signInWithPasskey(): Promise<Step> {
  const optionsJSON = await post<Parameters<typeof startAuthentication>[0]["optionsJSON"]>("/api/session/passkey/options");
  const credential = await startAuthentication({ optionsJSON });
  return post<Step>("/api/session/passkey", { credential });
}

export async function addPasskey(name: string) {
  const optionsJSON = await post<Parameters<typeof startRegistration>[0]["optionsJSON"]>("/api/me/passkeys/options");
  const credential = await startRegistration({ optionsJSON });
  return post("/api/me/passkeys", { name, credential });
}

/** A sensible default name for a passkey made on this device. */
export function deviceName(): string {
  const ua = navigator.userAgent;
  if (/iPhone/.test(ua)) return "iPhone";
  if (/iPad/.test(ua)) return "iPad";
  if (/Android/.test(ua)) return "Android phone";
  if (/Mac OS X/.test(ua)) return "Mac";
  if (/Windows/.test(ua)) return "Windows Hello";
  return "Passkey";
}
