"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

process.env.TOKEN_ENCRYPTION_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const { encryptToken, decryptToken } = require("../lib/token-crypto");

test("AES-256-GCM encrypts and decrypts tokens", () => {
  const token = "example-sensitive-access-token";
  const encrypted = encryptToken(token);

  assert.notEqual(encrypted, token);
  assert.equal(decryptToken(encrypted), token);
});

test("AES-256-GCM uses a fresh IV for each encryption", () => {
  const first = encryptToken("same-token");
  const second = encryptToken("same-token");

  assert.notEqual(first, second);
  assert.equal(decryptToken(first), "same-token");
  assert.equal(decryptToken(second), "same-token");
});

test("tampered ciphertext is rejected", () => {
  const encrypted = encryptToken("token-to-protect");
  const parts = encrypted.split(":");
  parts[2] = (parts[2][0] === "0" ? "1" : "0") + parts[2].slice(1);

  assert.throws(() => decryptToken(parts.join(":")));
});
