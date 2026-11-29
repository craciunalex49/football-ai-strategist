"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createTikTokTokenProvider } = require("../lib/tiktok-token-provider");

test("returns a valid access token without refreshing", async () => {
  const provider = createTikTokTokenProvider({
    tokenStore: {
      load: async () => ({
        access_token: "valid-access",
        refresh_token: "refresh",
        expires_at: Date.now() + 60 * 60 * 1000
      }),
      save: async () => assert.fail("Should not save a valid token")
    },
    refreshAccessToken: async () => assert.fail("Should not refresh a valid token")
  });

  assert.equal(await provider.getAccessToken(1), "valid-access");
});

test("refreshes and saves an expired account token", async () => {
  let saved;
  const provider = createTikTokTokenProvider({
    tokenStore: {
      load: async () => ({
        access_token: "expired-access",
        refresh_token: "refresh",
        expires_at: Date.now() - 1000,
        scopes: "video.list"
      }),
      save: async value => { saved = value; }
    },
    refreshAccessToken: async ({ refreshToken, accountId }) => {
      assert.equal(refreshToken, "refresh");
      assert.equal(accountId, 2);
      return {
        access_token: "new-access",
        refresh_token: "new-refresh",
        expires_in: 3600,
        scope: "video.list,user.info.basic"
      };
    }
  });

  assert.equal(await provider.getAccessToken(2), "new-access");
  assert.equal(saved.platformAccountId, 2);
  assert.equal(saved.accessToken, "new-access");
  assert.equal(saved.refreshToken, "new-refresh");
});

test("rejects an account without a stored token", async () => {
  const provider = createTikTokTokenProvider({
    tokenStore: { load: async () => null, save: async () => {} },
    refreshAccessToken: async () => ({})
  });

  await assert.rejects(() => provider.getAccessToken(3), /No saved TikTok connection/);
});

test("shares one refresh operation between concurrent requests for the same account", async () => {
  let refreshCount = 0;
  let saveCount = 0;
  const tokenStore = {
    load: async () => ({
      access_token: "expired-access",
      refresh_token: "refresh",
      expires_at: Date.now() - 1000
    }),
    save: async () => { saveCount += 1; }
  };
  const provider = createTikTokTokenProvider({
    tokenStore,
    refreshAccessToken: async () => {
      refreshCount += 1;
      await new Promise(resolve => setTimeout(resolve, 20));
      return {
        access_token: "fresh-access",
        refresh_token: "fresh-refresh",
        expires_in: 3600
      };
    }
  });

  const results = await Promise.all([
    provider.getAccessToken(9),
    provider.getAccessToken(9),
    provider.getAccessToken(9)
  ]);

  assert.deepEqual(results, ["fresh-access", "fresh-access", "fresh-access"]);
  assert.equal(refreshCount, 1);
  assert.equal(saveCount, 1);
});

test("returns a platform token with no expiry without attempting refresh", async () => {
  const provider = createTikTokTokenProvider({
    tokenStore: {
      load: async () => ({
        access_token: "page-access-token",
        refresh_token: null,
        expires_at: null
      }),
      save: async () => assert.fail("A non-expiring token must not be refreshed")
    },
    refreshAccessToken: async () => assert.fail("A non-expiring token must not be refreshed")
  });

  assert.equal(await provider.getAccessToken(11), "page-access-token");
});
