"use strict";

const crypto = require("crypto");

const TOKEN_ENCRYPTION_KEY = process.env.TOKEN_ENCRYPTION_KEY;

function getEncryptionKey() {
  if (
    !TOKEN_ENCRYPTION_KEY ||
    !/^[0-9a-f]{64}$/i.test(TOKEN_ENCRYPTION_KEY)
  ) {
    throw new Error(
      "TOKEN_ENCRYPTION_KEY must be 64 hexadecimal characters."
    );
  }

  return Buffer.from(TOKEN_ENCRYPTION_KEY, "hex");
}

function encryptToken(value) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error("Token must be a non-empty string.");
  }

  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final()
  ]);
  const tag = cipher.getAuthTag();

  return [
    iv.toString("hex"),
    tag.toString("hex"),
    encrypted.toString("hex")
  ].join(":");
}

function decryptToken(value) {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error("Encrypted token must be a non-empty string.");
  }

  const parts = value.split(":");
  if (parts.length !== 3) {
    throw new Error("Invalid encrypted token format.");
  }

  const [ivHex, tagHex, encryptedHex] = parts;
  if (![ivHex, tagHex, encryptedHex].every(part => /^[0-9a-f]+$/i.test(part))) {
    throw new Error("Invalid encrypted token format.");
  }

  const key = getEncryptionKey();
  const iv = Buffer.from(ivHex, "hex");
  const tag = Buffer.from(tagHex, "hex");
  const encrypted = Buffer.from(encryptedHex, "hex");

  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error("Invalid encrypted token format.");
  }

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);

  return Buffer.concat([
    decipher.update(encrypted),
    decipher.final()
  ]).toString("utf8");
}

module.exports = { encryptToken, decryptToken };
