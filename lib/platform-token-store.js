"use strict";

function createPlatformTokenStore({ supabase, encryptToken, decryptToken }) {
  if (!supabase) {
    throw new Error("Supabase client is required.");
  }
  if (typeof encryptToken !== "function" || typeof decryptToken !== "function") {
    throw new Error("Token encryption and decryption functions are required.");
  }

  function validateAccountId(platformAccountId) {
    const id = Number(platformAccountId);
    if (!Number.isSafeInteger(id) || id <= 0) {
      throw new Error("A valid platform_account_id is required.");
    }
    return id;
  }

  return {
    async load(platformAccountId) {
      const accountId = validateAccountId(platformAccountId);
      const { data, error } = await supabase
        .from("platform_tokens")
        .select(
          "platform_account_id, access_token_encrypted, refresh_token_encrypted, expires_at, scopes"
        )
        .eq("platform_account_id", accountId)
        .maybeSingle();

      if (error) {
        throw new Error("Could not load platform connection tokens.");
      }
      if (!data) {
        return null;
      }

      return {
        platform_account_id: data.platform_account_id,
        access_token: decryptToken(data.access_token_encrypted),
        refresh_token: data.refresh_token_encrypted
          ? decryptToken(data.refresh_token_encrypted)
          : null,
        expires_at: data.expires_at
          ? new Date(data.expires_at).getTime()
          : null,
        scopes: data.scopes || null
      };
    },

    async save({
      platformAccountId,
      accessToken,
      refreshToken,
      expiresAt = null,
      scopes = null
    }) {
      const accountId = validateAccountId(platformAccountId);
      if (typeof accessToken !== "string" || accessToken.length === 0) {
        throw new Error("A non-empty access token is required.");
      }
      if (refreshToken !== undefined && refreshToken !== null &&
          (typeof refreshToken !== "string" || refreshToken.length === 0)) {
        throw new Error("Refresh token must be a non-empty string or null.");
      }

      const expiry = expiresAt === null
        ? null
        : new Date(expiresAt).toISOString();

      let refreshTokenEncrypted = null;
      if (refreshToken === undefined) {
        const { data: existing, error: existingError } = await supabase
          .from("platform_tokens")
          .select("refresh_token_encrypted")
          .eq("platform_account_id", accountId)
          .maybeSingle();

        if (existingError) {
          throw new Error("Could not preserve the existing refresh token.");
        }
        refreshTokenEncrypted = existing?.refresh_token_encrypted || null;
      } else {
        refreshTokenEncrypted = refreshToken ? encryptToken(refreshToken) : null;
      }

      const { data, error } = await supabase
        .from("platform_tokens")
        .upsert(
          {
            platform_account_id: accountId,
            access_token_encrypted: encryptToken(accessToken),
            refresh_token_encrypted: refreshTokenEncrypted,
            expires_at: expiry,
            scopes,
            updated_at: new Date().toISOString()
          },
          { onConflict: "platform_account_id" }
        )
        .select("platform_account_id")
        .single();

      if (error || !data) {
        throw new Error("Could not save platform connection tokens.");
      }

      return { platform_account_id: data.platform_account_id };
    }
  };
}

module.exports = { createPlatformTokenStore };
