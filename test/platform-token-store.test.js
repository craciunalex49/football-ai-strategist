"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createPlatformTokenStore } = require("../lib/platform-token-store");

function createMockSupabase({ selectedData = null, selectError = null, upsertError = null } = {}) {
  const calls = { from: [], select: [], eq: [], upsert: [] };
  const query = {
    select(columns) {
      calls.select.push(columns);
      return this;
    },
    eq(column, value) {
      calls.eq.push([column, value]);
      return this;
    },
    maybeSingle: async () => ({ data: selectedData, error: selectError }),
    upsert(values, options) {
      calls.upsert.push([values, options]);
      return {
        select() {
          return {
            single: async () => ({
              data: upsertError ? null : { platform_account_id: values.platform_account_id },
              error: upsertError
            })
          };
        }
      };
    }
  };

  return {
    calls,
    client: {
      from(table) {
        calls.from.push(table);
        return query;
      }
    }
  };
}

const encryptToken = value => `encrypted:${value}`;
const decryptToken = value => value.replace(/^encrypted:/, "");

test("load decrypts tokens for the requested account", async () => {
  const mock = createMockSupabase({
    selectedData: {
      platform_account_id: 7,
      access_token_encrypted: "encrypted:access",
      refresh_token_encrypted: "encrypted:refresh",
      expires_at: "2026-12-01T10:00:00.000Z",
      scopes: "read"
    }
  });
  const store = createPlatformTokenStore({
    supabase: mock.client,
    encryptToken,
    decryptToken
  });

  const token = await store.load(7);

  assert.equal(token.platform_account_id, 7);
  assert.equal(token.access_token, "access");
  assert.equal(token.refresh_token, "refresh");
  assert.equal(token.scopes, "read");
  assert.deepEqual(mock.calls.eq, [["platform_account_id", 7]]);
});

test("load returns null when the account has no saved token", async () => {
  const mock = createMockSupabase();
  const store = createPlatformTokenStore({
    supabase: mock.client,
    encryptToken,
    decryptToken
  });

  assert.equal(await store.load(3), null);
});

test("save encrypts tokens and upserts by platform_account_id", async () => {
  const mock = createMockSupabase();
  const store = createPlatformTokenStore({
    supabase: mock.client,
    encryptToken,
    decryptToken
  });

  const result = await store.save({
    platformAccountId: 12,
    accessToken: "access",
    refreshToken: "refresh",
    expiresAt: "2026-12-01T10:00:00.000Z",
    scopes: "read"
  });

  assert.deepEqual(result, { platform_account_id: 12 });
  const [values, options] = mock.calls.upsert[0];
  assert.equal(values.access_token_encrypted, "encrypted:access");
  assert.equal(values.refresh_token_encrypted, "encrypted:refresh");
  assert.deepEqual(options, { onConflict: "platform_account_id" });
});

test("rejects invalid account IDs and empty access tokens", async () => {
  const mock = createMockSupabase();
  const store = createPlatformTokenStore({
    supabase: mock.client,
    encryptToken,
    decryptToken
  });

  await assert.rejects(() => store.load(0), /valid platform_account_id/);
  await assert.rejects(
    () => store.save({ platformAccountId: 1, accessToken: "" }),
    /non-empty access token/
  );
});

test("preserves an existing refresh token when reauthorization omits one", async () => {
  const mock = createMockSupabase({
    selectedData: { refresh_token_encrypted: "encrypted:existing-refresh" }
  });
  const store = createPlatformTokenStore({
    supabase: mock.client,
    encryptToken,
    decryptToken
  });

  await store.save({
    platformAccountId: 14,
    accessToken: "new-access"
  });

  const [values] = mock.calls.upsert[0];
  assert.equal(values.refresh_token_encrypted, "encrypted:existing-refresh");
});
