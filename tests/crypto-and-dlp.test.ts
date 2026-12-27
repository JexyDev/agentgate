import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  decryptSecret,
  deriveVaultKey,
  encryptSecret,
  generateApiKey,
  hashPassword,
  maskSecret,
  signSessionToken,
  signWebhookPayload,
  verifyPassword,
  verifySessionToken,
} from "../src/core/crypto.js";
import { escapeCsvCell, toSafeCsv } from "../src/core/csv.js";
import { scanAndRedact } from "../src/core/dlp.js";

describe("crypto & secret vault", () => {
  it("hashes and verifies passwords with scrypt timing-safe check", () => {
    const hash = hashPassword("SuperSecret!2026");
    assert.equal(verifyPassword("SuperSecret!2026", hash), true);
    assert.equal(verifyPassword("WrongPassword", hash), false);
    assert.equal(verifyPassword("SuperSecret!2026", "invalid-format"), false);
  });

  it("signs and verifies session tokens and rejects tampering or expiry", () => {
    const secret = "test-session-secret-32-bytes-minimum";
    const token = signSessionToken(
      {
        sub: "user-1",
        tenantId: "tenant-1",
        email: "owner@acme.local",
        role: "owner",
        exp: Date.now() + 60_000,
      },
      secret,
    );
    const verified = verifySessionToken(token, secret);
    assert.ok(verified);
    assert.equal(verified.role, "owner");
    assert.equal(verifySessionToken(`${token}x`, secret), null);

    const expired = signSessionToken(
      {
        sub: "user-1",
        tenantId: "tenant-1",
        email: "owner@acme.local",
        role: "owner",
        exp: Date.now() - 1000,
      },
      secret,
    );
    assert.equal(verifySessionToken(expired, secret), null);
  });

  it("encrypts and decrypts secrets with AES-256-GCM and rejects tampered authTag", () => {
    const key = deriveVaultKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    const blob = encryptSecret("sk_live_example_123456789", key);
    assert.equal(decryptSecret(blob, key), "sk_live_example_123456789");
    assert.throws(() =>
      decryptSecret({ ...blob, authTag: Buffer.alloc(16, 1).toString("base64") }, key),
    );
    assert.equal(maskSecret("sk_live_example_123456789"), "sk_••••••789");
  });

  it("generates prefixed API keys and HMAC webhook signatures", () => {
    const k = generateApiKey();
    assert.ok(k.rawKey.startsWith("ag_live_"));
    assert.equal(k.keyHash.length, 64);
    const sig = signWebhookPayload("1700000000", '{"ok":true}', "whsec_test");
    assert.match(sig, /^t=1700000000,v1=[0-9a-f]{64}$/);
  });
});

describe("DLP redaction scanner", () => {
  it("redacts API keys, AWS keys, JWTs, sensitive keys, and Indonesian NIK", () => {
    const input = {
      note: "aws=AKIAIOSFODNN7EXAMPLE openai=sk-abcdefghijklmnopqrstuvwx nik=3273011205950001",
      apiKey: "super-secret-value",
      email: "user@example.com",
    };
    const res = scanAndRedact(input, { redactEmails: true });
    assert.equal(res.hasCriticalOrHigh, true);
    assert.ok(res.findings.length >= 4);
    assert.ok(!JSON.stringify(res.redacted).includes("AKIAIOSFODNN7EXAMPLE"));
    assert.ok(!JSON.stringify(res.redacted).includes("sk-abcdefghijklmnopqrstuvwx"));
    assert.ok(!JSON.stringify(res.redacted).includes("3273011205950001"));
    assert.ok(!JSON.stringify(res.redacted).includes("super-secret-value"));
    assert.ok(JSON.stringify(res.redacted).includes("[REDACTED:EMAIL_PII]"));
  });

  it("leaves benign values untouched", () => {
    const res = scanAndRedact({ query: "SELECT count(*) FROM invoices", limit: 20 });
    assert.equal(res.findings.length, 0);
    assert.equal(res.hasCriticalOrHigh, false);
  });
});

describe("CSV formula neutralization", () => {
  it("prefixes formula injection starters safely", () => {
    assert.equal(escapeCsvCell("=cmd|' /C calc'!A0"), `"'=cmd|' /C calc'!A0"`);
    assert.equal(escapeCsvCell("+123"), `"+123"`.replace("+", "'+"));
    const csv = toSafeCsv(["a", "b"], [["@SUM(1,2)", 'ok "quote"']]);
    assert.ok(csv.includes(`"'@SUM(1,2)"`));
    assert.ok(csv.includes(`"ok ""quote"""`));
  });
});
