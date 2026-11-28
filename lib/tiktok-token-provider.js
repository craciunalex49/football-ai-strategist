"use strict";

function createTikTokTokenProvider({ tokenStore, refreshAccessToken }) {
  if (!tokenStore || typeof tokenStore.load !== "function" ||
      typeof tokenStore.save !== "function") {
    throw new Error("A compatible platform token store is required.");
  }
  if (typeof refreshAccessToken !== "function") {
    throw new Error("A TikTok refresh function is required.");
  }

  const inFlightRefreshes = new Map();

  async function getAccessToken(platformAccountId) {
    const id = Number(platformAccountId);
    if (!Number.isSafeInteger(id) || id <= 0) {
      throw new Error("A valid platform_account_id is required.");
    }

    const token = await tokenStore.load(id);
    if (!token) {
      throw new Error("No saved TikTok connection for this account.");
    }

    // Some platforms (notably Facebook Page tokens) can issue tokens without
    // an expiry timestamp. Treat an explicitly absent expiry as non-expiring.
    const expiresAt = token.expires_at;
    if (expiresAt === null || expiresAt === undefined ||
        Date.now() < Number(expiresAt) - 5 * 60 * 1000) {
      return token.access_token;
    }

    if (!token.refresh_token) {
      throw new Error("No TikTok refresh token. Reconnect this account.");
    }

    if (!inFlightRefreshes.has(id)) {
      const refreshPromise = (async () => {
        const refreshed = await refreshAccessToken({
          refreshToken: token.refresh_token,
          accountId: id
        });

        if (!refreshed || !refreshed.access_token || !refreshed.expires_in) {
          throw new Error("TikTok returned incomplete refreshed token data.");
        }

        await tokenStore.save({
          platformAccountId: id,
          accessToken: refreshed.access_token,
          refreshToken: refreshed.refresh_token || token.refresh_token,
          expiresAt: Date.now() + Number(refreshed.expires_in) * 1000,
          scopes: refreshed.scope || token.scopes || null
        });

        return refreshed.access_token;
      })();

      inFlightRefreshes.set(id, refreshPromise);
      refreshPromise.finally(() => inFlightRefreshes.delete(id)).catch(() => {});
    }

    return inFlightRefreshes.get(id);
  }

  return { getAccessToken };
}

module.exports = { createTikTokTokenProvider };
