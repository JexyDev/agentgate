import crypto from "node:crypto";
import type { Role } from "../shared/types.js";

const SCRYPT_KEYLEN = 64;

export interface SessionPayload {
  sub: string;
  tenantId: string;
  email: string;
  role: Role;
  exp: number;
}

export interface EncryptedBlob {
  ciphertext: string;
  iv: string;
  authTag: string;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN).toString("hex");
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") {
    return false;
  }
  const salt = parts[1];
  const expectedHex = parts[2];
  if (!salt || !expectedHex) {
    return false;
  }
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  const expected = Buffer.from(expectedHex, "hex");
  if (derived.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expected);
}

export function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export function generateApiKey(): { rawKey: string; prefix: string; keyHash: string } {
  const tokenBody = crypto.randomBytes(24).toString("base64url");
  const rawKey = `ag_live_${tokenBody}`;
  const prefix = rawKey.slice(0, 14);
  const keyHash = sha256Hex(rawKey);
  return { rawKey, prefix, keyHash };
}

export function signSessionToken(payload: SessionPayload, secret: string): string {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(encoded).digest("base64url");
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string, secret: string): SessionPayload | null {
  const parts = token.split(".");
  if (parts.length !== 2) {
    return null;
  }
  const encoded = parts[0];
  const sig = parts[1];
  if (!encoded || !sig) {
    return null;
  }
  const expectedSig = crypto.createHmac("sha256", secret).update(encoded).digest();
  const actualSig = Buffer.from(sig, "base64url");
  if (expectedSig.length !== actualSig.length) {
    return null;
  }
  if (!crypto.timingSafeEqual(expectedSig, actualSig)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as SessionPayload;
    if (
      typeof parsed.sub !== "string" ||
      typeof parsed.tenantId !== "string" ||
      typeof parsed.email !== "string" ||
      typeof parsed.role !== "string" ||
      typeof parsed.exp !== "number"
    ) {
      return null;
    }
    if (Date.now() > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function deriveVaultKey(hexOrSecret: string): Buffer {
  if (/^[0-9a-fA-F]{64}$/.test(hexOrSecret)) {
    return Buffer.from(hexOrSecret, "hex");
  }
  return crypto.createHash("sha256").update(hexOrSecret, "utf8").digest();
}

export function encryptSecret(plaintext: string, keyBuffer: Buffer): EncryptedBlob {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ciphertext: encrypted.toString("base64"),
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
  };
}

export function decryptSecret(blob: EncryptedBlob, keyBuffer: Buffer): string {
  const iv = Buffer.from(blob.iv, "base64");
  const authTag = Buffer.from(blob.authTag, "base64");
  const encrypted = Buffer.from(blob.ciphertext, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuffer, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  return decrypted.toString("utf8");
}

export function maskSecret(value: string): string {
  if (value.length <= 6) {
    return "••••••";
  }
  const head = value.slice(0, 3);
  const tail = value.slice(-3);
  return `${head}••••••${tail}`;
}

export function signWebhookPayload(
  timestamp: string,
  payloadJson: string,
  signingSecret: string,
): string {
  const sig = crypto
    .createHmac("sha256", signingSecret)
    .update(`${timestamp}.${payloadJson}`, "utf8")
    .digest("hex");
  return `t=${timestamp},v1=${sig}`;
}
