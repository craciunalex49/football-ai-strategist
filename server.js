const express = require("express");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");
const { encryptToken, decryptToken } = require("./lib/token-crypto");
const { createPlatformTokenStore } = require("./lib/platform-token-store");
const { createTikTokTokenProvider } = require("./lib/tiktok-token-provider");
const { fetchAllRows } = require("./lib/supabase-pagination");


const app = express();
app.set("trust proxy", 1);

const allowedOrigin = "https://craciunalex49.github.io";

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", allowedOrigin);
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Allow-Credentials", "true");

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});

app.use(express.json({ limit: "100kb" }));
app.post("/auth/login", (req, res) => {
  if (!DASHBOARD_ACCESS_PASSWORD || !SESSION_SECRET) {
    return res.status(503).json({ success: false, error: "Dashboard authentication is not configured." });
  }
  if (req.headers.origin && req.headers.origin !== allowedOrigin) {
    return res.status(403).json({ success: false, error: "Origin not allowed." });
  }
  const now = Date.now();
  const clientKey = req.ip || req.socket.remoteAddress || "unknown";
  const recentFailures = (loginFailures.get(clientKey) || []).filter(time => now - time < LOGIN_WINDOW_MS);
  if (recentFailures.length >= LOGIN_MAX_ATTEMPTS) {
    return res.status(429).json({ success: false, error: "Prea multe încercări. Încearcă din nou peste 15 minute." });
  }

  const supplied = Buffer.from(String(req.body?.password || ""));
  const expected = Buffer.from(DASHBOARD_ACCESS_PASSWORD);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    recentFailures.push(now);
    loginFailures.set(clientKey, recentFailures);
    return res.status(401).json({ success: false, error: "Parolă incorectă." });
  }
  loginFailures.delete(clientKey);
  const token = createDashboardSession();
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    maxAge: SESSION_DURATION_SECONDS * 1000,
    path: "/"
  });
  return res.json({ success: true, token });
});

app.get("/auth/session", (req, res) => {
  const authorization = req.headers.authorization || "";
  const bearerToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  const cookieHeader = req.headers.cookie || "";
  const cookie = cookieHeader.split(";").map(part => part.trim())
    .find(part => part.startsWith(SESSION_COOKIE_NAME + "="));
  const cookieToken = cookie ? decodeURIComponent(cookie.slice(SESSION_COOKIE_NAME.length + 1)) : "";
  return res.json({ success: true, authenticated: isValidDashboardSession(bearerToken || cookieToken) });
});

app.post("/auth/logout", (req, res) => {
  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    path: "/"
  });
  return res.json({ success: true });
});


app.use(dashboardAuth);


const PORT = process.env.PORT || 3000;
const CLIENT_KEY = process.env.TIKTOK_CLIENT_KEY;
const CLIENT_SECRET = process.env.TIKTOK_CLIENT_SECRET;
const REDIRECT_URI = process.env.TIKTOK_REDIRECT_URI;
const SESSION_SECRET = process.env.SESSION_SECRET;
const TOKEN_ENCRYPTION_KEY = process.env.TOKEN_ENCRYPTION_KEY;
const DASHBOARD_ACCESS_PASSWORD = process.env.DASHBOARD_ACCESS_PASSWORD;
const SESSION_COOKIE_NAME = "fas_session";
const SESSION_DURATION_SECONDS = 30 * 24 * 60 * 60;
const loginFailures = new Map();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 5;

function createDashboardSession() {
  const payload = Buffer.from(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + SESSION_DURATION_SECONDS
  })).toString("base64url");
  const signature = crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
  return payload + "." + signature;
}

function isValidDashboardSession(token) {
  if (!SESSION_SECRET || typeof token !== "string") return false;
  const separator = token.lastIndexOf(".");
  if (separator < 1) return false;
  const payload = token.slice(0, separator);
  const supplied = Buffer.from(token.slice(separator + 1));
  const expected = Buffer.from(
    crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url")
  );
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return Number.isFinite(data.exp) && data.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function dashboardAuth(req, res, next) {
  const publicPaths = new Set([
    "/health", "/supabase-health", "/auth/session", "/auth/login",
    "/auth/callback", "/auth/instagram/callback", "/auth/facebook/callback", "/auth/youtube/callback"
  ]);
  if (publicPaths.has(req.path)) return next();

  if (!DASHBOARD_ACCESS_PASSWORD || !SESSION_SECRET) {
    return res.status(503).json({
      success: false,
      error: "Dashboard authentication is not configured. Set DASHBOARD_ACCESS_PASSWORD and SESSION_SECRET."
    });
  }

  const authorization = req.headers.authorization || "";
  const bearerToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  const cookieHeader = req.headers.cookie || "";
  const cookie = cookieHeader.split(";").map(part => part.trim())
    .find(part => part.startsWith(SESSION_COOKIE_NAME + "="));
  const cookieToken = cookie ? decodeURIComponent(cookie.slice(SESSION_COOKIE_NAME.length + 1)) : "";
  const token = bearerToken || cookieToken;
  if (!isValidDashboardSession(token)) {
    return res.status(401).json({ success: false, error: "Authentication required." });
  }

  if (req.headers.origin && req.headers.origin !== allowedOrigin) {
    return res.status(403).json({ success: false, error: "Origin not allowed." });
  }
  next();
}


const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SECRET_KEY = process.env.SUPABASE_SECRET_KEY;

const supabase =
  SUPABASE_URL && SUPABASE_SECRET_KEY
    ? createClient(SUPABASE_URL, SUPABASE_SECRET_KEY, {
        auth: {
          persistSession: false,
          autoRefreshToken: false,
          detectSessionInUrl: false
        }
      })
    : null;

const tokenStore = supabase
  ? createPlatformTokenStore({ supabase, encryptToken, decryptToken })
  : null;

const tiktokTokenProvider = tokenStore
  ? createTikTokTokenProvider({
      tokenStore,
      refreshAccessToken: async ({ refreshToken }) => {
        const body = new URLSearchParams({
          client_key: CLIENT_KEY,
          client_secret: CLIENT_SECRET,
          grant_type: "refresh_token",
          refresh_token: refreshToken
        });

        const response = await fetch(
          "https://open.tiktokapis.com/v2/oauth/token/",
          {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body
          }
        );
        const result = await response.json();

        if (!response.ok || result.error || !result.access_token) {
          console.error("TikTok token refresh failed:", {
            status: response.status,
            error: result.error || "Missing access token"
          });
          throw new Error("TikTok token refresh failed. Reconnect this account.");
        }

        return result;
      }
    })
  : null;

const INSTAGRAM_REDIRECT_URI = process.env.INSTAGRAM_REDIRECT_URI;
const INSTAGRAM_CONFIG_ID = process.env.INSTAGRAM_CONFIG_ID;
const pendingInstagramStates = new Map();

const instagramTokenProvider = tokenStore
  ? createTikTokTokenProvider({
      tokenStore,
      refreshAccessToken: async () => {
        throw new Error("Instagram Facebook Login token expired. Reconnect this account.");
      }
    })
  : null;

const FACEBOOK_APP_ID = process.env.FACEBOOK_APP_ID;
const FACEBOOK_APP_SECRET = process.env.FACEBOOK_APP_SECRET;
const FACEBOOK_REDIRECT_URI = process.env.FACEBOOK_REDIRECT_URI;
const FACEBOOK_GRAPH_VERSION = "v27.0";
const FACEBOOK_GRAPH_URL = "https://graph.facebook.com/" + FACEBOOK_GRAPH_VERSION;
const pendingFacebookStates = new Map();

const facebookTokenProvider = tokenStore
  ? createTikTokTokenProvider({
      tokenStore,
      refreshAccessToken: async () => {
        throw new Error("Facebook Page token requires reconnection.");
      }
    })
  : null;

const YOUTUBE_CLIENT_ID = process.env.YOUTUBE_CLIENT_ID;
const YOUTUBE_CLIENT_SECRET = process.env.YOUTUBE_CLIENT_SECRET;
const YOUTUBE_REDIRECT_URI = process.env.YOUTUBE_REDIRECT_URI;
const pendingYouTubeStates = new Map();

const youtubeTokenProvider = tokenStore
  ? createTikTokTokenProvider({
      tokenStore,
      refreshAccessToken: async ({ refreshToken }) => {
        const body = new URLSearchParams({
          client_id: YOUTUBE_CLIENT_ID,
          client_secret: YOUTUBE_CLIENT_SECRET,
          grant_type: "refresh_token",
          refresh_token: refreshToken
        });
        const response = await fetch("https://oauth2.googleapis.com/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body
        });
        const result = await response.json();
        if (!response.ok || !result.access_token) {
          console.error("YouTube token refresh failed:", response.status);
          throw new Error("YouTube token refresh failed. Reconnect this account.");
        }
        return result;
      }
    })
  : null;

const pendingStates = new Map();

async function resolveTikTokAccountId(requestedAccountId = null) {
  if (!supabase) throw new Error("Supabase is not configured.");

  if (requestedAccountId !== null && requestedAccountId !== undefined &&
      String(requestedAccountId).trim() !== "") {
    const id = Number(requestedAccountId);
    if (!Number.isSafeInteger(id) || id <= 0) {
      throw new Error("Invalid account_id.");
    }

    const { data, error } = await supabase
      .from("platform_accounts")
      .select("id")
      .eq("id", id)
      .eq("platform", "tiktok")
      .eq("is_active", true)
      .maybeSingle();

    if (error || !data) throw new Error("TikTok account not found or inactive.");
    return data.id;
  }

  const { data, error } = await supabase
    .from("platform_accounts")
    .select("id")
    .eq("platform", "tiktok")
    .eq("is_active", true)
    .order("connected_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (error) throw new Error("Could not load connected TikTok accounts.");
  if (data?.id) return data.id;

  // Backward-compatible bootstrap: migrate the existing single TikTok
  // connection into the new account-scoped tables on first use.
  const { data: legacyToken, error: legacyError } = await supabase
    .from("tiktok_tokens")
    .select("open_id, access_token_encrypted, refresh_token_encrypted, expires_at, scopes")
    .order("updated_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (legacyError) {
    throw new Error("Could not load the legacy TikTok connection.");
  }
  if (!legacyToken) return null;

  const { data: migratedAccount, error: migrateAccountError } = await supabase
    .from("platform_accounts")
    .upsert(
      {
        platform: "tiktok",
        external_account_id: legacyToken.open_id,
        username: legacyToken.open_id,
        display_name: legacyToken.open_id,
        account_type: "personal",
        is_active: true,
        updated_at: new Date().toISOString()
      },
      { onConflict: "platform,external_account_id" }
    )
    .select("id")
    .single();

  if (migrateAccountError || !migratedAccount) {
    throw new Error("Could not migrate the existing TikTok account.");
  }

  await tokenStore.save({
    platformAccountId: migratedAccount.id,
    accessToken: decryptToken(legacyToken.access_token_encrypted),
    refreshToken: legacyToken.refresh_token_encrypted
      ? decryptToken(legacyToken.refresh_token_encrypted)
      : null,
    expiresAt: legacyToken.expires_at || null,
    scopes: legacyToken.scopes || null
  });

  console.log("Migrated the existing TikTok connection:", migratedAccount.id);
  return migratedAccount.id;
}

async function getTikTokAccessToken(requestedAccountId = null) {
  if (!tiktokTokenProvider) throw new Error("Supabase is not configured.");
  const accountId = await resolveTikTokAccountId(requestedAccountId);
  if (!accountId) throw new Error("No saved TikTok connection.");
  return {
    accountId,
    accessToken: await tiktokTokenProvider.getAccessToken(accountId)
  };
}

app.get("/", (req, res) => {
  res.send(`
    <h1>Football AI Strategist</h1>
    <p>Backend is running.</p>
    <a href="/oauth">Connect with TikTok</a>
    <br><br>
    <a href="/videos">View authorized TikTok videos</a>
  `);
});

app.get("/health", (req, res) => {
  res.json({ service: "Football AI Strategist", status: "running" });
});

app.get("/supabase-health", async (req, res) => {
  if (!supabase) {
    return res.status(500).json({
      status: "error",
      message: "Supabase environment variables are missing."
    });
  }

  try {
    const { error } = await supabase
      .from("connection_test")
      .select("id")
      .limit(1);

    if (error && error.code !== "42P01" && error.code !== "PGRST205") {
      console.error("Supabase health check failed:", error.code);
      return res.status(502).json({
        status: "error",
        message: "Supabase connection check failed."
      });
    }

    return res.json({
      status: "connected",
      service: "Football AI Strategist"
    });
  } catch (err) {
    console.error("Supabase health check error:", err.message);
    return res.status(502).json({
      status: "error",
      message: "Supabase connection check failed."
    });
  }
});

app.get("/oauth", (req, res) => {
  if (!CLIENT_KEY || !REDIRECT_URI || !SESSION_SECRET) {
    return res.status(500).send("Server configuration is incomplete.");
  }

  const state = crypto.randomBytes(32).toString("hex");
  const signature = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(state)
    .digest("hex");

  pendingStates.set(state, Date.now());

  for (const [key, createdAt] of pendingStates) {
    if (Date.now() - createdAt > 10 * 60 * 1000) {
      pendingStates.delete(key);
    }
  }

  const url = new URL("https://www.tiktok.com/v2/auth/authorize/");
  url.searchParams.set("client_key", CLIENT_KEY);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "user.info.basic,video.list");
  url.searchParams.set("redirect_uri", REDIRECT_URI);
  url.searchParams.set("state", `${state}.${signature}`);

  return res.json({ authorization_url: url.toString() });
});

app.get("/auth/callback", async (req, res) => {
  const { code, state, error, error_description } = req.query;

  if (error) {
    return res.status(400).send(
      `TikTok authorization failed: ${String(error_description || error)}`
    );
  }

  if (typeof code !== "string" || typeof state !== "string") {
    return res.status(400).send("Missing authorization response.");
  }

  if (!SESSION_SECRET || !CLIENT_SECRET || !CLIENT_KEY || !REDIRECT_URI) {
    return res.status(500).send("Server configuration is incomplete.");
  }

  const separator = state.lastIndexOf(".");
  if (separator < 1) {
    return res.status(400).send("Invalid state.");
  }

  const stateValue = state.slice(0, separator);
  const suppliedSignature = state.slice(separator + 1);
  const createdAt = pendingStates.get(stateValue);

  if (!createdAt || Date.now() - createdAt > 10 * 60 * 1000) {
    pendingStates.delete(stateValue);
    return res.status(400).send("State expired. Please try again.");
  }

  const expectedSignature = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(stateValue)
    .digest("hex");

  const supplied = Buffer.from(suppliedSignature);
  const expected = Buffer.from(expectedSignature);

  if (
    supplied.length !== expected.length ||
    !crypto.timingSafeEqual(supplied, expected)
  ) {
    pendingStates.delete(stateValue);
    return res.status(400).send("State validation failed.");
  }

  pendingStates.delete(stateValue);

  try {
    const body = new URLSearchParams({
      client_key: CLIENT_KEY,
      client_secret: CLIENT_SECRET,
      code,
      grant_type: "authorization_code",
      redirect_uri: REDIRECT_URI
    });

    const response = await fetch(
      "https://open.tiktokapis.com/v2/oauth/token/",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body
      }
    );

    const result = await response.json();

    if (!response.ok || result.error || !result.access_token) {
      console.error("TikTok token exchange failed:", {
        status: response.status,
        error: result.error || "Missing access token"
      });

      return res.status(400).send(
        "TikTok token exchange failed. Check Render logs."
      );
    }

    if (!supabase) {
      return res.status(500).send("Supabase is not configured.");
    }

    if (!result.open_id || !result.expires_in) {
      return res.status(502).send("TikTok returned incomplete token data.");
    }

    const expiresAt = Date.now() + Number(result.expires_in) * 1000;

    const { error: saveError } = await supabase
      .from("tiktok_tokens")
      .upsert(
        {
          open_id: result.open_id,
          access_token_encrypted: encryptToken(result.access_token),
          refresh_token_encrypted: result.refresh_token
            ? encryptToken(result.refresh_token)
            : null,
          expires_at: new Date(expiresAt).toISOString(),
          scopes: result.scope || null,
          updated_at: new Date().toISOString()
        },
        { onConflict: "open_id" }
      );

    if (saveError) {
      console.error("Failed to save TikTok tokens:", saveError.code);
      return res.status(500).send(
        "Could not save TikTok connection. Check server logs."
      );
    }

    const { data: account, error: accountError } = await supabase
      .from("platform_accounts")
      .upsert(
        {
          platform: "tiktok",
          external_account_id: result.open_id,
          username: result.open_id,
          display_name: result.open_id,
          account_type: "personal",
          connected_at: new Date().toISOString(),
          is_active: true,
          updated_at: new Date().toISOString()
        },
        { onConflict: "platform,external_account_id" }
      )
      .select("id")
      .single();

    if (accountError || !account) {
      console.error("Failed to save TikTok platform account:", accountError?.code);
      return res.status(500).send(
        "Could not register TikTok account in the multi-platform database."
      );
    }

    await tokenStore.save({
      platformAccountId: account.id,
      accessToken: result.access_token,
      refreshToken: result.refresh_token,
      expiresAt,
      scopes: result.scope || null
    });

    console.log("TikTok account connected:", account.id);

    return res.redirect(
      "https://craciunalex49.github.io/football-ai-strategist/?connected=tiktok"
    );
  } catch (err) {
    console.error("OAuth callback failed:", err.message);
    res.status(500).send("Authorization failed. Check Render logs.");
  }
});
app.get("/oauth/instagram", (req, res) => {
  if (!FACEBOOK_APP_ID || !INSTAGRAM_CONFIG_ID || !INSTAGRAM_REDIRECT_URI || !SESSION_SECRET) {
    return res.status(503).send("Instagram Unified Login is not configured on the backend.");
  }

  const stateValue = crypto.randomBytes(32).toString("hex");
  const signature = crypto.createHmac("sha256", SESSION_SECRET).update(stateValue).digest("hex");
  pendingInstagramStates.set(stateValue, Date.now());
  for (const [key, createdAt] of pendingInstagramStates) {
    if (Date.now() - createdAt > 10 * 60 * 1000) pendingInstagramStates.delete(key);
  }

  const url = new URL("https://www.facebook.com/" + FACEBOOK_GRAPH_VERSION + "/dialog/oauth");
  url.searchParams.set("client_id", FACEBOOK_APP_ID);
  url.searchParams.set("redirect_uri", INSTAGRAM_REDIRECT_URI);
  url.searchParams.set("config_id", INSTAGRAM_CONFIG_ID);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("override_default_response_type", "true");
  url.searchParams.set("state", stateValue + "." + signature);
  return res.json({ authorization_url: url.toString() });
});

app.get("/auth/instagram/callback", async (req, res) => {
  const { code, state, error, error_description } = req.query;
  if (error) return res.status(400).send("Instagram authorization failed: " + String(error_description || error));
  if (typeof code !== "string" || typeof state !== "string") {
    return res.status(400).send("Missing Instagram authorization response.");
  }
  if (!FACEBOOK_APP_ID || !FACEBOOK_APP_SECRET || !INSTAGRAM_CONFIG_ID ||
      !INSTAGRAM_REDIRECT_URI || !SESSION_SECRET || !supabase) {
    return res.status(503).send("Instagram Unified Login backend configuration is incomplete.");
  }

  const separator = state.lastIndexOf(".");
  const stateValue = state.slice(0, separator);
  const suppliedSignature = state.slice(separator + 1);
  const createdAt = pendingInstagramStates.get(stateValue);
  if (separator < 1 || !createdAt || Date.now() - createdAt > 10 * 60 * 1000) {
    pendingInstagramStates.delete(stateValue);
    return res.status(400).send("Instagram OAuth state expired. Please try again.");
  }
  const expectedSignature = crypto.createHmac("sha256", SESSION_SECRET).update(stateValue).digest("hex");
  const supplied = Buffer.from(suppliedSignature);
  const expected = Buffer.from(expectedSignature);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    pendingInstagramStates.delete(stateValue);
    return res.status(400).send("Instagram OAuth state validation failed.");
  }
  pendingInstagramStates.delete(stateValue);

  try {
    const exchangeUrl = new URL(FACEBOOK_GRAPH_URL + "/oauth/access_token");
    exchangeUrl.searchParams.set("client_id", FACEBOOK_APP_ID);
    exchangeUrl.searchParams.set("client_secret", FACEBOOK_APP_SECRET);
    exchangeUrl.searchParams.set("redirect_uri", INSTAGRAM_REDIRECT_URI);
    exchangeUrl.searchParams.set("code", code);
    const tokenResponse = await fetch(exchangeUrl.toString());
    const tokenResult = await tokenResponse.json();
    if (!tokenResponse.ok || !tokenResult.access_token) {
      console.error("Instagram Unified Login code exchange failed:", tokenResponse.status);
      return res.status(502).send("Could not exchange the Instagram authorization code.");
    }

    const linkedAccounts = [];
    let accountsUrl = new URL(FACEBOOK_GRAPH_URL + "/me/assigned_instagram_accounts");
    accountsUrl.searchParams.set("fields", "id,username,name");
    accountsUrl.searchParams.set("limit", "100");
    accountsUrl.searchParams.set("access_token", tokenResult.access_token);
    for (let pageNumber = 0; accountsUrl && pageNumber < 20; pageNumber += 1) {
      const accountsResponse = await fetch(accountsUrl.toString());
      const accountsResult = await accountsResponse.json();
      if (!accountsResponse.ok) {
        console.error("Instagram assigned account lookup failed:", accountsResult.error?.message || accountsResult.error?.code);
        return res.status(502).send("Could not retrieve Instagram accounts assigned to the selected business portfolio.");
      }
      linkedAccounts.push(...(accountsResult.data || []));
      accountsUrl = accountsResult.paging?.next ? new URL(accountsResult.paging.next) : null;
    }

    if (!linkedAccounts.length) {
      return res.status(400).send("No Instagram professional account was assigned to this business integration. Check the selected business portfolio and Instagram assets in Meta.");
    }

    for (const instagram of linkedAccounts) {
      const externalId = String(instagram.id || "");
      if (!externalId) continue;
      const { data: account, error: accountError } = await supabase
        .from("platform_accounts")
        .upsert({
          platform: "instagram",
          external_account_id: externalId,
          username: instagram.username || externalId,
          display_name: instagram.name || instagram.username || externalId,
          account_type: "professional",
          connected_at: new Date().toISOString(),
          is_active: true,
          updated_at: new Date().toISOString()
        }, { onConflict: "platform,external_account_id" })
        .select("id")
        .single();
      if (accountError || !account) throw new Error("Could not save linked Instagram professional account.");

      await tokenStore.save({
        platformAccountId: account.id,
        accessToken: tokenResult.access_token,
        refreshToken: null,
        expiresAt: null,
        scopes: "Instagram Unified Login configuration " + INSTAGRAM_CONFIG_ID
      });
    }

    return res.redirect("https://craciunalex49.github.io/football-ai-strategist/?connected=instagram");
  } catch (err) {
    console.error("Instagram Unified Login callback failed:", err.message);
    return res.status(500).send("Instagram authorization failed. Check backend logs.");
  }
});

app.get("/sync-instagram", async (req, res) => {
  if (!supabase || !instagramTokenProvider) {
    return res.status(503).json({ success: false, error: "Instagram integration is not configured." });
  }
  try {
    let accountQuery = supabase.from("platform_accounts")
      .select("id, external_account_id")
      .eq("platform", "instagram")
      .eq("is_active", true);
    if (req.query.account_id !== undefined) {
      const accountId = Number(req.query.account_id);
      if (!Number.isSafeInteger(accountId) || accountId <= 0) {
        return res.status(400).json({ success: false, error: "Invalid account_id." });
      }
      accountQuery = accountQuery.eq("id", accountId);
    }
    const { data: accounts, error: accountError } = await accountQuery;
    if (accountError) throw accountError;
    if (!accounts?.length) return res.status(404).json({ success: false, error: "No connected Instagram professional account found." });

    let totalSynced = 0;
    for (const account of accounts) {
      const accessToken = await instagramTokenProvider.getAccessToken(account.id);
      let after = null;
      let pageCount = 0;
      do {
        const url = new URL(FACEBOOK_GRAPH_URL + "/" + encodeURIComponent(account.external_account_id) + "/media");
        url.searchParams.set("fields", "id,caption,media_type,media_product_type,permalink,thumbnail_url,timestamp,like_count,comments_count,total_views_count,saved_count,shares_count,total_like_count,total_comments_count");
        url.searchParams.set("limit", "50");
        url.searchParams.set("access_token", accessToken);
        if (after) url.searchParams.set("after", after);
        const response = await fetch(url.toString());
        const result = await response.json();
        if (!response.ok) throw new Error("Instagram media request failed.");

        const rows = (result.data || []).map(media => ({
          platform_account_id: account.id,
          platform_video_id: media.id,
          title: (media.caption || "").slice(0, 250) || media.media_type || "Instagram media",
          description: media.caption || null,
          created_at: media.timestamp || null,
          permalink: media.permalink || null,
          thumbnail_url: media.thumbnail_url || null,
          platform_metadata: {
            media_type: media.media_type || null,
            views: Number(media.total_views_count || 0),
            likes: Number(media.total_like_count ?? media.like_count ?? 0),
            comments: Number(media.total_comments_count ?? media.comments_count ?? 0),
            saves: Number(media.saved_count || 0),
            shares: Number(media.shares_count || 0)
          }
        }));
        if (rows.length) {
          const { data: saved, error: saveError } = await supabase
            .from("social_videos")
            .upsert(rows, { onConflict: "platform_account_id,platform_video_id" })
            .select("id, platform_video_id");
          if (saveError || !saved) throw new Error("Could not save Instagram media.");
          const byId = new Map(rows.map(row => [row.platform_video_id, row]));
          const history = saved.map(item => {
            const row = byId.get(item.platform_video_id);
            return {
              social_video_id: item.id,
              views: row.platform_metadata.views,
              likes: row.platform_metadata.likes,
              comments: row.platform_metadata.comments,
              shares: row.platform_metadata.shares,
              saves: row.platform_metadata.saves,
              metrics_extra: { platform: "instagram", media_type: row.platform_metadata.media_type, saves: row.platform_metadata.saves, shares: row.platform_metadata.shares }
            };
          });
          const { error: historyError } = await supabase.from("social_stats_history").insert(history);
          if (historyError) throw new Error("Could not save Instagram statistics.");
          totalSynced += saved.length;
        }
        after = result.paging?.cursors?.after || null;
        pageCount += 1;
      } while (after && pageCount < 100);
    }
    return res.json({ success: true, synced: totalSynced, accounts: accounts.length });
  } catch (err) {
    console.error("Instagram sync failed:", err.message);
    return res.status(500).json({ success: false, error: "Instagram synchronization failed." });
  }
});

app.get("/oauth/facebook", (req, res) => {
  if (!FACEBOOK_APP_ID || !FACEBOOK_REDIRECT_URI || !SESSION_SECRET) {
    return res.status(503).send("Facebook OAuth is not configured on the backend.");
  }
  const stateValue = crypto.randomBytes(32).toString("hex");
  const signature = crypto.createHmac("sha256", SESSION_SECRET).update(stateValue).digest("hex");
  pendingFacebookStates.set(stateValue, Date.now());
  for (const [key, createdAt] of pendingFacebookStates) {
    if (Date.now() - createdAt > 10 * 60 * 1000) pendingFacebookStates.delete(key);
  }

  const url = new URL("https://www.facebook.com/" + FACEBOOK_GRAPH_VERSION + "/dialog/oauth");
  url.searchParams.set("client_id", FACEBOOK_APP_ID);
  url.searchParams.set("redirect_uri", FACEBOOK_REDIRECT_URI);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "pages_show_list,pages_read_engagement,business_management");
  url.searchParams.set("state", stateValue + "." + signature);
  return res.json({ authorization_url: url.toString() });
});

app.get("/auth/facebook/callback", async (req, res) => {
  const { code, state, error, error_description } = req.query;
  if (error) return res.status(400).send("Facebook authorization failed: " + String(error_description || error));
  if (typeof code !== "string" || typeof state !== "string") {
    return res.status(400).send("Missing Facebook authorization response.");
  }
  if (!FACEBOOK_APP_ID || !FACEBOOK_APP_SECRET || !FACEBOOK_REDIRECT_URI || !SESSION_SECRET || !supabase) {
    return res.status(503).send("Facebook OAuth backend configuration is incomplete.");
  }

  const separator = state.lastIndexOf(".");
  const stateValue = state.slice(0, separator);
  const suppliedSignature = state.slice(separator + 1);
  const createdAt = pendingFacebookStates.get(stateValue);
  if (separator < 1 || !createdAt || Date.now() - createdAt > 10 * 60 * 1000) {
    pendingFacebookStates.delete(stateValue);
    return res.status(400).send("Facebook OAuth state expired. Please try again.");
  }
  const expectedSignature = crypto.createHmac("sha256", SESSION_SECRET).update(stateValue).digest("hex");
  const supplied = Buffer.from(suppliedSignature);
  const expected = Buffer.from(expectedSignature);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    pendingFacebookStates.delete(stateValue);
    return res.status(400).send("Facebook OAuth state validation failed.");
  }
  pendingFacebookStates.delete(stateValue);

  try {
    const exchangeUrl = new URL(FACEBOOK_GRAPH_URL + "/oauth/access_token");
    exchangeUrl.searchParams.set("client_id", FACEBOOK_APP_ID);
    exchangeUrl.searchParams.set("client_secret", FACEBOOK_APP_SECRET);
    exchangeUrl.searchParams.set("redirect_uri", FACEBOOK_REDIRECT_URI);
    exchangeUrl.searchParams.set("code", code);
    const shortResponse = await fetch(exchangeUrl.toString());
    const shortToken = await shortResponse.json();
    if (!shortResponse.ok || !shortToken.access_token) {
      console.error("Facebook code exchange failed:", shortResponse.status);
      return res.status(502).send("Could not exchange the Facebook authorization code.");
    }

    const longUrl = new URL(FACEBOOK_GRAPH_URL + "/oauth/access_token");
    longUrl.searchParams.set("grant_type", "fb_exchange_token");
    longUrl.searchParams.set("client_id", FACEBOOK_APP_ID);
    longUrl.searchParams.set("client_secret", FACEBOOK_APP_SECRET);
    longUrl.searchParams.set("fb_exchange_token", shortToken.access_token);
    const longResponse = await fetch(longUrl.toString());
    const longToken = await longResponse.json();
    if (!longResponse.ok || !longToken.access_token) {
      console.error("Facebook long-lived token exchange failed:", longResponse.status);
      return res.status(502).send("Could not obtain a long-lived Facebook token.");
    }

    const pages = [];
    let nextUrl = new URL(FACEBOOK_GRAPH_URL + "/me/accounts");
    nextUrl.searchParams.set("fields", "id,name,access_token,category,tasks");
    nextUrl.searchParams.set("limit", "100");
    nextUrl.searchParams.set("access_token", longToken.access_token);
    for (let pageNumber = 0; nextUrl && pageNumber < 20; pageNumber += 1) {
      const pagesResponse = await fetch(nextUrl.toString());
      const pageData = await pagesResponse.json();
      if (!pagesResponse.ok) {
        console.error("Facebook Page listing failed:", pagesResponse.error?.message || pagesResponse.error?.code);
        return res.status(502).send("Could not list the Facebook Pages available to this account.");
      }
      pages.push(...(pageData.data || []));
      nextUrl = pageData.paging?.next ? new URL(pageData.paging.next) : null;
    }

    if (!pages.length) {
      return res.status(400).send("No Facebook Pages were granted to this app. Check pages_show_list permission.");
    }

    let savedCount = 0;
    for (const page of pages) {
      if (!page.id || !page.access_token) continue;
      const { data: account, error: accountError } = await supabase
        .from("platform_accounts")
        .upsert({
          platform: "facebook",
          external_account_id: String(page.id),
          username: String(page.id),
          display_name: page.name || String(page.id),
          account_type: "page",
          connected_at: new Date().toISOString(),
          is_active: true,
          updated_at: new Date().toISOString()
        }, { onConflict: "platform,external_account_id" })
        .select("id")
        .single();
      if (accountError || !account) throw new Error("Could not save Facebook Page account.");
      await tokenStore.save({
        platformAccountId: account.id,
        accessToken: page.access_token,
        refreshToken: null,
        expiresAt: null,
        scopes: "pages_show_list,pages_read_engagement,business_management"
      });
      savedCount += 1;
    }

    if (!savedCount) throw new Error("No Facebook Page access tokens were returned.");
    return res.redirect("https://craciunalex49.github.io/football-ai-strategist/?connected=facebook");
  } catch (err) {
    console.error("Facebook OAuth callback failed:", err.message);
    return res.status(500).send("Facebook authorization failed. Check backend logs.");
  }
});

app.get("/sync-facebook", async (req, res) => {
  if (!supabase || !facebookTokenProvider) {
    return res.status(503).json({ success: false, error: "Facebook integration is not configured." });
  }
  try {
    let accountQuery = supabase.from("platform_accounts")
      .select("id, external_account_id, display_name")
      .eq("platform", "facebook")
      .eq("is_active", true);
    if (req.query.account_id !== undefined) {
      const accountId = Number(req.query.account_id);
      if (!Number.isSafeInteger(accountId) || accountId <= 0) {
        return res.status(400).json({ success: false, error: "Invalid account_id." });
      }
      accountQuery = accountQuery.eq("id", accountId);
    }
    const { data: accounts, error: accountError } = await accountQuery;
    if (accountError) throw accountError;
    if (!accounts?.length) return res.status(404).json({ success: false, error: "No connected Facebook Page found." });

    let totalSynced = 0;
    let totalPostsScanned = 0;
    let totalVideoPostsFound = 0;
    const diagnostics = [];
    for (const account of accounts) {
      const accessToken = await facebookTokenProvider.getAccessToken(account.id);
      const postsUrl = new URL(FACEBOOK_GRAPH_URL + "/" + encodeURIComponent(account.external_account_id) + "/feed");
      postsUrl.searchParams.set(
        "fields",
        "id,message,created_time,permalink_url,status_type,is_published,source,full_picture,attachments{media_type,type,url,target,media},shares,reactions.limit(0).summary(true),comments.limit(0).summary(true)"
      );
      postsUrl.searchParams.set("limit", "100");
      postsUrl.searchParams.set("access_token", accessToken);

      let nextUrl = postsUrl;
      let accountPosts = 0;
      let accountVideos = 0;
      const attachmentTypes = {};
      const statusTypes = {};
      for (let pageNumber = 0; nextUrl && pageNumber < 20; pageNumber += 1) {
        const response = await fetch(nextUrl.toString());
        const result = await response.json();
        if (!response.ok) {
          console.error("Facebook Page feed request failed:", {
            pageId: account.external_account_id,
            status: response.status,
            code: result.error?.code,
            subcode: result.error?.error_subcode,
            message: result.error?.message
          });
          throw new Error(
            result.error?.code === 10 || result.error?.code === 200 || result.error?.code === 283
              ? "Meta nu permite citirea feed-ului cu accesul actual. Verifică pages_read_engagement și rolul de administrator al paginii."
              : "Facebook Page feed request failed: " + (result.error?.message || "unknown Graph API error")
          );
        }

        const posts = Array.isArray(result.data) ? result.data : [];
        accountPosts += posts.length;
        totalPostsScanned += posts.length;
        const videoPosts = posts.filter(post => {
          const attachments = post.attachments?.data || [];
          for (const attachment of attachments) {
            const type = String(attachment.media_type || attachment.type || "unknown").toLowerCase();
            attachmentTypes[type] = (attachmentTypes[type] || 0) + 1;
          }
          const status = String(post.status_type || "unknown").toLowerCase();
          statusTypes[status] = (statusTypes[status] || 0) + 1;
          const isVideoStatus = /video|reel/.test(status);
          const hasVideoAttachment = attachments.some(attachment => {
            const type = String(attachment.media_type || attachment.type || "").toLowerCase();
            return /video|reel/.test(type);
          });
          return Boolean(post.source) || isVideoStatus || hasVideoAttachment;
        });
        accountVideos += videoPosts.length;
        totalVideoPostsFound += videoPosts.length;

        const rows = videoPosts.map(post => {
          const attachment = (post.attachments?.data || []).find(item => {
            const type = String(item.media_type || item.type || "").toLowerCase();
            return /video|reel/.test(type);
          }) || (post.attachments?.data || [])[0] || {};
          const media = attachment.media || {};
          const image = media.image || {};
          return {
            platform_account_id: account.id,
            platform_video_id: String(post.id),
            title: (post.message || attachment.title || "Facebook video").slice(0, 250),
            description: post.message || null,
            created_at: post.created_time || null,
            permalink: post.permalink_url || attachment.url || attachment.target?.url || null,
            thumbnail_url: image.src || media.thumbnail_url || post.full_picture || null,
            platform_metadata: {
              views: 0,
              likes: Number(post.reactions?.summary?.total_count || 0),
              comments: Number(post.comments?.summary?.total_count || 0),
              shares: Number(post.shares?.count || 0),
              media_source_available: Boolean(post.source),
              status_type: post.status_type || null,
              metrics_note: "Facebook Page feed does not expose a universal video view count."
            }
          };
        });

        if (rows.length) {
          const { data: saved, error: saveError } = await supabase
            .from("social_videos")
            .upsert(rows, { onConflict: "platform_account_id,platform_video_id" })
            .select("id, platform_video_id");
          if (saveError || !saved) throw new Error("Could not save Facebook videos.");
          const byId = new Map(rows.map(row => [row.platform_video_id, row]));
          const history = saved.map(item => {
            const row = byId.get(item.platform_video_id);
            return {
              social_video_id: item.id,
              views: row.platform_metadata.views,
              likes: row.platform_metadata.likes,
              comments: row.platform_metadata.comments,
              shares: row.platform_metadata.shares,
              metrics_extra: {
                platform: "facebook",
                views_available: false,
                metrics_note: row.platform_metadata.metrics_note
              }
            };
          });
          const { error: historyError } = await supabase.from("social_stats_history").insert(history);
          if (historyError) throw new Error("Could not save Facebook video statistics.");
          totalSynced += saved.length;
        }
        nextUrl = result.paging?.next ? new URL(result.paging.next) : null;
      }
      diagnostics.push({
        page_name: account.display_name,
        posts_scanned: accountPosts,
        video_posts_detected: accountVideos,
        status_types: statusTypes,
        attachment_types: attachmentTypes
      });
    }
    return res.json({
      success: true,
      synced: totalSynced,
      accounts: accounts.length,
      posts_scanned: totalPostsScanned,
      video_posts_found: totalVideoPostsFound,
      diagnostics,
      note: "Sync uses Page Feed. Reels are not returned by Page Feed; Page VideoReels is write-only in the current Graph API."
    });
  } catch (err) {
    console.error("Facebook sync failed:", err.message);
    return res.status(500).json({ success: false, error: err.message || "Facebook synchronization failed." });
  }
});

app.get("/oauth/youtube", (req, res) => {
  if (!YOUTUBE_CLIENT_ID || !YOUTUBE_REDIRECT_URI || !SESSION_SECRET) {
    return res.status(503).send("YouTube OAuth is not configured on the backend.");
  }

  const stateValue = crypto.randomBytes(32).toString("hex");
  const signature = crypto.createHmac("sha256", SESSION_SECRET).update(stateValue).digest("hex");
  pendingYouTubeStates.set(stateValue, Date.now());

  for (const [key, createdAt] of pendingYouTubeStates) {
    if (Date.now() - createdAt > 10 * 60 * 1000) pendingYouTubeStates.delete(key);
  }

  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.searchParams.set("client_id", YOUTUBE_CLIENT_ID);
  url.searchParams.set("redirect_uri", YOUTUBE_REDIRECT_URI);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "https://www.googleapis.com/auth/youtube.readonly");
  url.searchParams.set("access_type", "offline");
  url.searchParams.set("prompt", "consent");
  url.searchParams.set("include_granted_scopes", "true");
  url.searchParams.set("state", stateValue + "." + signature);
  return res.json({ authorization_url: url.toString() });
});

app.get("/auth/youtube/callback", async (req, res) => {
  const { code, state, error, error_description } = req.query;
  if (error) return res.status(400).send("YouTube authorization failed: " + String(error_description || error));
  if (typeof code !== "string" || typeof state !== "string") {
    return res.status(400).send("Missing YouTube authorization response.");
  }
  if (!YOUTUBE_CLIENT_ID || !YOUTUBE_CLIENT_SECRET || !YOUTUBE_REDIRECT_URI || !SESSION_SECRET || !supabase) {
    return res.status(503).send("YouTube OAuth backend configuration is incomplete.");
  }

  const separator = state.lastIndexOf(".");
  const stateValue = state.slice(0, separator);
  const suppliedSignature = state.slice(separator + 1);
  const createdAt = pendingYouTubeStates.get(stateValue);
  if (separator < 1 || !createdAt || Date.now() - createdAt > 10 * 60 * 1000) {
    pendingYouTubeStates.delete(stateValue);
    return res.status(400).send("YouTube OAuth state expired. Please try again.");
  }

  const expectedSignature = crypto.createHmac("sha256", SESSION_SECRET).update(stateValue).digest("hex");
  const supplied = Buffer.from(suppliedSignature);
  const expected = Buffer.from(expectedSignature);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    pendingYouTubeStates.delete(stateValue);
    return res.status(400).send("YouTube OAuth state validation failed.");
  }
  pendingYouTubeStates.delete(stateValue);

  try {
    const body = new URLSearchParams({
      code,
      client_id: YOUTUBE_CLIENT_ID,
      client_secret: YOUTUBE_CLIENT_SECRET,
      redirect_uri: YOUTUBE_REDIRECT_URI,
      grant_type: "authorization_code"
    });
    const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body
    });
    const tokens = await tokenResponse.json();
    if (!tokenResponse.ok || !tokens.access_token) {
      console.error("YouTube code exchange failed:", tokenResponse.status);
      return res.status(502).send("Could not exchange the YouTube authorization code.");
    }

    const channelResponse = await fetch(
      "https://www.googleapis.com/youtube/v3/channels?part=snippet,statistics,contentDetails&mine=true",
      { headers: { Authorization: "Bearer " + tokens.access_token } }
    );
    const channelData = await channelResponse.json();
    const channel = channelData.items?.[0];
    if (!channelResponse.ok || !channel?.id) {
      console.error("YouTube channel lookup failed:", channelData.error?.message || channelResponse.status);
      return res.status(502).send("Could not retrieve the authorized YouTube channel.");
    }

    const { data: account, error: accountError } = await supabase
      .from("platform_accounts")
      .upsert({
        platform: "youtube",
        external_account_id: channel.id,
        username: channel.snippet?.customUrl || channel.id,
        display_name: channel.snippet?.title || channel.id,
        avatar_url: channel.snippet?.thumbnails?.default?.url || null,
        account_type: "channel",
        connected_at: new Date().toISOString(),
        is_active: true,
        updated_at: new Date().toISOString()
      }, { onConflict: "platform,external_account_id" })
      .select("id")
      .single();

    if (accountError || !account) {
      console.error("YouTube account save failed:", accountError?.code);
      return res.status(500).send("Could not save the YouTube channel.");
    }

    await tokenStore.save({
      platformAccountId: account.id,
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: tokens.expires_in ? Date.now() + Number(tokens.expires_in) * 1000 : null,
      scopes: tokens.scope || "https://www.googleapis.com/auth/youtube.readonly"
    });

    await supabase.from("platform_stats_history").insert({
      platform_account_id: account.id,
      followers: Number(channel.statistics?.subscriberCount || 0),
      total_views: Number(channel.statistics?.viewCount || 0),
      metrics_extra: { video_count: Number(channel.statistics?.videoCount || 0) }
    });

    return res.redirect("https://craciunalex49.github.io/football-ai-strategist/?connected=youtube");
  } catch (err) {
    console.error("YouTube OAuth callback failed:", err.message);
    return res.status(500).send("YouTube authorization failed. Check backend logs.");
  }
});

app.get("/sync-youtube", async (req, res) => {
  if (!supabase || !youtubeTokenProvider) {
    return res.status(503).json({ success: false, error: "YouTube integration is not configured." });
  }

  try {
    const accountIdValue = req.query.account_id;
    let accountQuery = supabase.from("platform_accounts")
      .select("id, external_account_id")
      .eq("platform", "youtube")
      .eq("is_active", true);
    if (accountIdValue !== undefined) {
      const accountId = Number(accountIdValue);
      if (!Number.isSafeInteger(accountId) || accountId <= 0) {
        return res.status(400).json({ success: false, error: "Invalid account_id." });
      }
      accountQuery = accountQuery.eq("id", accountId);
    }
    const { data: accounts, error: accountError } = await accountQuery;
    if (accountError) throw accountError;
    if (!accounts?.length) return res.status(404).json({ success: false, error: "No connected YouTube channel found." });

    let totalSynced = 0;
    for (const account of accounts) {
      const accessToken = await youtubeTokenProvider.getAccessToken(account.id);
      const channelResponse = await fetch(
        "https://www.googleapis.com/youtube/v3/channels?part=contentDetails,statistics&mine=true",
        { headers: { Authorization: "Bearer " + accessToken } }
      );
      const channelData = await channelResponse.json();
      const channel = channelData.items?.find(item => item.id === account.external_account_id);
      const uploadsPlaylistId = channel?.contentDetails?.relatedPlaylists?.uploads;
      if (!channelResponse.ok || !uploadsPlaylistId) {
        throw new Error("Could not retrieve the uploads playlist for YouTube account " + account.id);
      }

      let pageToken = null;
      let pageCount = 0;
      const videoIds = [];
      do {
        const params = new URLSearchParams({
          part: "contentDetails",
          playlistId: uploadsPlaylistId,
          maxResults: "50"
        });
        if (pageToken) params.set("pageToken", pageToken);
        const playlistResponse = await fetch(
          "https://www.googleapis.com/youtube/v3/playlistItems?" + params.toString(),
          { headers: { Authorization: "Bearer " + accessToken } }
        );
        const playlistData = await playlistResponse.json();
        if (!playlistResponse.ok) throw new Error("YouTube playlist request failed.");
        videoIds.push(...(playlistData.items || []).map(item => item.contentDetails?.videoId).filter(Boolean));
        pageToken = playlistData.nextPageToken || null;
        pageCount += 1;
      } while (pageToken && pageCount < 100);

      for (let offset = 0; offset < videoIds.length; offset += 50) {
        const batch = videoIds.slice(offset, offset + 50);
        if (!batch.length) continue;
        const params = new URLSearchParams({
          part: "snippet,contentDetails,statistics",
          id: batch.join(",")
        });
        const videosResponse = await fetch(
          "https://www.googleapis.com/youtube/v3/videos?" + params.toString(),
          { headers: { Authorization: "Bearer " + accessToken } }
        );
        const videosData = await videosResponse.json();
        if (!videosResponse.ok) throw new Error("YouTube video statistics request failed.");

        const rows = (videosData.items || []).map(video => {
          const durationMatch = String(video.contentDetails?.duration || "").match(/PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?/);
          const duration = durationMatch
            ? Number(durationMatch[1] || 0) * 3600 + Number(durationMatch[2] || 0) * 60 + Number(durationMatch[3] || 0)
            : null;
          return {
            platform_account_id: account.id,
            platform_video_id: video.id,
            title: video.snippet?.title || null,
            description: video.snippet?.description || null,
            created_at: video.snippet?.publishedAt || null,
            duration,
            permalink: "https://www.youtube.com/watch?v=" + video.id,
            thumbnail_url: video.snippet?.thumbnails?.high?.url || video.snippet?.thumbnails?.default?.url || null,
            platform_metadata: {
              views: Number(video.statistics?.viewCount || 0),
              likes: Number(video.statistics?.likeCount || 0),
              comments: Number(video.statistics?.commentCount || 0)
            }
          };
        });

        if (!rows.length) continue;
        const { data: saved, error: saveError } = await supabase
          .from("social_videos")
          .upsert(rows, { onConflict: "platform_account_id,platform_video_id" })
          .select("id, platform_video_id");
        if (saveError || !saved) throw new Error("Could not save YouTube videos.");

        const rowById = new Map(rows.map(row => [row.platform_video_id, row]));
        const historyRows = saved.map(video => {
          const row = rowById.get(video.platform_video_id);
          return {
            social_video_id: video.id,
            views: row.platform_metadata.views,
            likes: row.platform_metadata.likes,
            comments: row.platform_metadata.comments,
            shares: 0,
            metrics_extra: { platform: "youtube" }
          };
        });
        const { error: historyError } = await supabase.from("social_stats_history").insert(historyRows);
        if (historyError) throw new Error("Could not save YouTube video statistics.");
        totalSynced += saved.length;
      }
    }

    return res.json({ success: true, synced: totalSynced, accounts: accounts.length });
  } catch (err) {
    console.error("YouTube sync failed:", err.message);
    return res.status(500).json({ success: false, error: "YouTube synchronization failed." });
  }
});

app.get("/platform-health", async (req, res) => {
  if (!supabase) {
    return res.status(500).json({
      success: false,
      status: "error",
      error: "Supabase is not configured."
    });
  }

  const tables = [
    "platform_accounts",
    "platform_tokens",
    "social_videos",
    "social_stats_history",
    "social_analytics",
    "platform_stats_history"
  ];

  const checks = await Promise.all(tables.map(async table => {
    try {
      const { count, error } = await supabase
        .from(table)
        .select("id", { count: "exact", head: true });
      return {
        table,
        status: error ? "error" : "ok",
        count: error ? null : count
      };
    } catch (error) {
      return { table, status: "error", count: null };
    }
  }));

  const ready = checks.every(check => check.status === "ok");
  return res.status(ready ? 200 : 503).json({
    success: ready,
    status: ready ? "ready" : "needs_attention",
    tables: checks
  });
});

app.get("/platform-accounts", async (req, res) => {
  if (!supabase) {
    return res.status(500).json({ success: false, error: "Supabase is not configured." });
  }

  try {
    const data = await fetchAllRows((start, end) =>
      supabase
        .from("platform_accounts")
        .select("id, platform, external_account_id, username, display_name, avatar_url, account_type, connected_at, is_active")
        .order("connected_at", { ascending: false })
        .range(start, end)
    );

    return res.json({
      success: true,
      accounts: data || [],
      platforms: ["tiktok", "instagram", "facebook", "youtube"]
    });
  } catch (err) {
    console.error("Platform accounts request failed:", err.code || err.message);
    return res.status(500).json({
      success: false,
      error: "Could not load connected platform accounts."
    });
  }
});

app.get("/platform-overview", async (req, res) => {
  if (!supabase) {
    return res.status(500).json({ success: false, error: "Supabase is not configured." });
  }

  try {
    const { data: accounts, error: accountsError } = await supabase
      .from("platform_accounts")
      .select("id, platform, username, display_name, avatar_url, connected_at, is_active")
      .eq("is_active", true)
      .order("connected_at", { ascending: false });

    if (accountsError) throw accountsError;

    const accountIds = (accounts || []).map(account => account.id);
    if (accountIds.length === 0) {
      return res.json({
        success: true,
        accounts: [],
        summary: {
          connected_accounts: 0,
          total_videos: 0,
          total_views: 0,
          total_likes: 0,
          total_comments: 0,
          total_shares: 0
        },
        by_platform: {}
      });
    }

    const videos = await fetchAllRows((start, end) =>
      supabase
        .from("social_videos")
        .select("id, platform_account_id, platform_video_id, title, description, created_at, permalink, thumbnail_url")
        .in("platform_account_id", accountIds)
        .range(start, end)
    );

    const videoIds = (videos || []).map(video => video.id);
    let history = [];
    if (videoIds.length > 0) {
      history = await fetchAllRows((start, end) =>
        supabase
          .from("social_stats_history")
          .select("social_video_id, recorded_at, views, likes, comments, shares, reach, saves")
          .in("social_video_id", videoIds)
          .order("recorded_at", { ascending: false })
          .range(start, end)
      );
    }

    const latestByVideo = new Map();
    for (const snapshot of history) {
      if (!latestByVideo.has(snapshot.social_video_id)) {
        latestByVideo.set(snapshot.social_video_id, snapshot);
      }
    }

    const accountById = new Map((accounts || []).map(account => [account.id, account]));
    const byPlatform = {};
    const summary = {
      connected_accounts: accounts.length,
      total_videos: videos?.length || 0,
      total_views: 0,
      total_likes: 0,
      total_comments: 0,
      total_shares: 0
    };

    for (const video of videos || []) {
      const platform = accountById.get(video.platform_account_id)?.platform;
      if (!platform) continue;
      const stats = latestByVideo.get(video.id) || {};
      if (!byPlatform[platform]) {
        byPlatform[platform] = {
          accounts: accounts.filter(account => account.platform === platform).length,
          videos: 0, views: 0, likes: 0, comments: 0, shares: 0
        };
      }
      const bucket = byPlatform[platform];
      bucket.videos += 1;
      for (const metric of ["views", "likes", "comments", "shares"]) {
        const value = Number(stats[metric] || 0);
        bucket[metric] += value;
        summary["total_" + metric] += value;
      }
    }

    return res.json({
      success: true,
      accounts,
      summary,
      by_platform: byPlatform
    });
  } catch (err) {
    console.error("Platform overview failed:", err.code || err.message);
    return res.status(500).json({
      success: false,
      error: "Could not build the multi-platform overview."
    });
  }
});

app.get("/platform-videos", async (req, res) => {
  if (!supabase) {
    return res.status(500).json({ success: false, error: "Supabase is not configured." });
  }

  const platform = String(req.query.platform || "").toLowerCase();
  const accountIdValue = req.query.account_id;
  if (!["tiktok", "instagram", "facebook", "youtube"].includes(platform)) {
    return res.status(400).json({ success: false, error: "A valid platform is required." });
  }

  try {
    let accountQuery = supabase
      .from("platform_accounts")
      .select("id")
      .eq("platform", platform)
      .eq("is_active", true);

    if (accountIdValue !== undefined) {
      const accountId = Number(accountIdValue);
      if (!Number.isSafeInteger(accountId) || accountId <= 0) {
        return res.status(400).json({ success: false, error: "Invalid account_id." });
      }
      accountQuery = accountQuery.eq("id", accountId);
    }

    const { data: accounts, error: accountError } = await accountQuery;
    if (accountError) throw accountError;
    const accountIds = (accounts || []).map(account => account.id);
    if (accountIds.length === 0) {
      return res.json({ success: true, platform, videos: [] });
    }

    const videos = await fetchAllRows((start, end) =>
      supabase
        .from("social_videos")
        .select("*")
        .in("platform_account_id", accountIds)
        .order("created_at", { ascending: false })
        .range(start, end)
    );

    const videoIds = (videos || []).map(video => video.id);
    let history = [];
    if (videoIds.length > 0) {
      history = await fetchAllRows((start, end) =>
        supabase
          .from("social_stats_history")
          .select("social_video_id, recorded_at, views, likes, comments, shares, reach, saves, metrics_extra")
          .in("social_video_id", videoIds)
          .order("recorded_at", { ascending: false })
          .range(start, end)
      );
    }

    const latestByVideo = new Map();
    for (const snapshot of history) {
      if (!latestByVideo.has(snapshot.social_video_id)) {
        latestByVideo.set(snapshot.social_video_id, snapshot);
      }
    }

    return res.json({
      success: true,
      platform,
      videos: (videos || []).map(video => ({
        ...video,
        stats: latestByVideo.get(video.id) || null
      }))
    });
  } catch (err) {
    console.error("Platform videos request failed:", err.code || err.message);
    return res.status(500).json({
      success: false,
      error: "Could not load videos for this platform."
    });
  }
});

app.get("/videos", async (req, res) => {
  try {
    const { accountId, accessToken } = await getTikTokAccessToken(req.query.account_id);

    const fields = [
      "id",
      "create_time",
      "cover_image_url",
      "share_url",
      "video_description",
      "duration",
      "title",
      "like_count",
      "comment_count",
      "share_count",
      "view_count"
    ].join(",");

    const response = await fetch(
      `https://open.tiktokapis.com/v2/video/list/?fields=${encodeURIComponent(fields)}`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ max_count: 20 })
      }
    );

    const result = await response.json();

    if (!response.ok || result.error?.code !== "ok") {
      console.error("TikTok video list failed:", result.error);
      return res.status(502).json({
        error: "TikTok could not return the video list.",
        details: result.error || null
      });
    }

    res.json({
      count: result.data?.videos?.length || 0,
      videos: result.data?.videos || [],
      has_more: result.data?.has_more || false,
      cursor: result.data?.cursor || null
    });
  } catch (err) {
    console.error("Video request failed:", err.message);
    res.status(500).json({
      error: "Could not load TikTok videos."
    });
  }
});

app.get("/sync-videos", async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({
        error: "Supabase is not configured."
      });
    }

    const { accountId, accessToken } = await getTikTokAccessToken(req.query.account_id);

    const fields = [
      "id",
      "create_time",
      "cover_image_url",
      "share_url",
     "video_description",
      "duration",
      "title",
      "like_count",
      "comment_count",
      "share_count",
      "view_count"
    ].join(",");

    let cursor;
    let hasMore = true;
    let synced = 0;
    let pages = 0;
    const maxPages = 100;
    const seenCursors = new Set();

    while (hasMore && pages < maxPages) {
      const body = { max_count: 20 };

      if (cursor !== undefined && cursor !== null) {
        body.cursor = cursor;
      }

      const response = await fetch(
        `https://open.tiktokapis.com/v2/video/list/?fields=${encodeURIComponent(fields)}`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify(body)
        }
      );

      const result = await response.json();

      if (!response.ok || result.error?.code !== "ok") {
        console.error("TikTok sync failed:", result.error);
        return res.status(502).json({
          error: "Could not retrieve TikTok videos.",
          details: result.error || null,
          synced,
          pages
        });
      }

      const data = result.data || {};
      const videos = data.videos || [];

      const rows = videos.map((video) => ({
        video_id: video.id,
        create_time: video.create_time
          ? new Date(video.create_time * 1000).toISOString()
          : null,
        description: video.video_description || null,
        title: video.title || null,
        duration: video.duration ?? null,
        share_url: video.share_url || null,
        cover_image_url: video.cover_image_url || null,
        view_count: video.view_count ?? 0,
        like_count: video.like_count ?? 0,
        comment_count: video.comment_count ?? 0,
        share_count: video.share_count ?? 0,
        imported_at: new Date().toISOString()
      }));

      if (rows.length > 0) {
        const { error } = await supabase
          .from("tiktok_videos")
          .upsert(rows, { onConflict: "video_id" });

        if (error) {
          console.error("Supabase video sync failed:", error.code);
          return res.status(500).json({
            error: "Could not save videos to Supabase.",
            code: error.code,
            synced,
            pages
          });
        }

        const historyRows = rows.map((row) => ({
          video_id: row.video_id,
          recorded_at: new Date().toISOString(),
          view_count: row.view_count,
          like_count: row.like_count,
          comment_count: row.comment_count,
          share_count: row.share_count
        }));

        const { error: historyError } = await supabase
          .from("video_stats_history")
          .insert(historyRows);

        if (historyError) {
          console.error(
            "Could not save video stats history:",
            historyError.code
          );

          return res.status(500).json({
            error: "Videos were synced, but their history could not be saved.",
            code: historyError.code,
            synced,
            pages
          });
        }

        const socialRows = rows.map((row) => ({
          platform_account_id: accountId,
          platform_video_id: row.video_id,
          title: row.title,
          description: row.description,
          created_at: row.create_time,
          duration: row.duration,
          permalink: row.share_url,
          thumbnail_url: row.cover_image_url,
          platform_metadata: {}
        }));

        const { data: savedSocialVideos, error: socialVideoError } = await supabase
          .from("social_videos")
          .upsert(socialRows, {
            onConflict: "platform_account_id,platform_video_id"
          })
          .select("id, platform_video_id");

        if (socialVideoError || !savedSocialVideos) {
          console.error("Could not save unified TikTok videos:", socialVideoError?.code);
          return res.status(500).json({
            error: "TikTok videos were saved to the legacy tables, but not to the unified tables.",
            code: socialVideoError?.code || null,
            synced,
            pages
          });
        }

        const statsByVideoId = new Map(rows.map(row => [row.video_id, row]));
        const socialHistoryRows = savedSocialVideos.map((video) => {
          const row = statsByVideoId.get(video.platform_video_id);
          return {
            social_video_id: video.id,
            recorded_at: new Date().toISOString(),
            views: row.view_count,
            likes: row.like_count,
            comments: row.comment_count,
            shares: row.share_count
          };
        });

        const { error: socialHistoryError } = await supabase
          .from("social_stats_history")
          .insert(socialHistoryRows);

        if (socialHistoryError) {
          console.error("Could not save unified TikTok stats:", socialHistoryError.code);
          return res.status(500).json({
            error: "TikTok videos were saved, but unified statistics history could not be saved.",
            code: socialHistoryError.code,
            synced,
            pages
          });
        }

        synced += rows.length;
      }

      pages += 1;
      hasMore = Boolean(data.has_more);

      if (!hasMore) {
        break;
      }

      const nextCursor = data.cursor;

      if (
        nextCursor === undefined ||
        nextCursor === null ||
        seenCursors.has(String(nextCursor))
      ) {
        console.error(
          "TikTok pagination stopped: invalid or repeated cursor."
        );

        return res.status(502).json({
          error: "Pagination stopped because TikTok returned an invalid or repeated cursor.",
          synced,
          pages
        });
      }

      seenCursors.add(String(nextCursor));
      cursor = nextCursor;
    }

    return res.json({
      success: true,
      synced,
      pages,
      has_more: hasMore,
      message: hasMore
        ? "Sync reached the 100-page safety limit. Run sync again to continue."
        : "All available TikTok video pages were synchronized."
    });
  } catch (err) {
    console.error("Video sync failed:", err.message);
    return res.status(500).json({
      error: "Video synchronization failed."
    });
  }
});
async function getTikTokVideoIdsForAccount(accountId) {
  const { data, error } = await supabase
    .from("social_videos")
    .select("platform_video_id")
    .eq("platform_account_id", accountId);

  if (error) {
    throw new Error("Could not load videos for the selected TikTok account.");
  }

  return [...new Set((data || []).map(row => row.platform_video_id).filter(Boolean))];
}

app.get("/analyze-videos", async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({
        error: "Supabase is not configured."
      });
    }

    let videoQuery = supabase
      .from("tiktok_videos")
      .select(
        "video_id, title, description, view_count, like_count, comment_count, share_count"
      );

    if (req.query.account_id !== undefined) {
      const accountId = await resolveTikTokAccountId(req.query.account_id);
      const videoIds = await getTikTokVideoIdsForAccount(accountId);
      if (videoIds.length === 0) {
        return res.json({
          success: true,
          analyzed: 0,
          average_engagement_rate: null,
          videos: [],
          message: "No videos found for this TikTok account. Sync videos first."
        });
      }
      videoQuery = videoQuery.in("video_id", videoIds);
    }

    const { data: videos, error: videosError } = await videoQuery;

    if (videosError) {
      console.error("Could not load videos for analysis:", videosError.code);
      return res.status(500).json({
        error: "Could not load videos from Supabase."
      });
    }

    if (!videos || videos.length === 0) {
      return res.json({
        success: true,
        analyzed: 0,
        message: "No videos found. Sync videos first."
      });
    }

    const analyzedVideos = videos.map((video) => {
      const views = Number(video.view_count) || 0;
      const likes = Number(video.like_count) || 0;
      const comments = Number(video.comment_count) || 0;
      const shares = Number(video.share_count) || 0;
      const interactions = likes + comments + shares;

      const engagementRate =
        views > 0 ? (interactions / views) * 100 : null;

      return {
        video_id: video.video_id,
        title: video.title || null,
        description: video.description || null,
        views,
        likes,
        comments,
        shares,
        interactions,
        engagement_rate: engagementRate
      };
    });

    const validRates = analyzedVideos
      .map((video) => video.engagement_rate)
      .filter((rate) => rate !== null);

    const averageRate =
      validRates.length > 0
        ? validRates.reduce((sum, rate) => sum + rate, 0) /
          validRates.length
        : null;

    const rows = analyzedVideos.map((video) => {
      let performance = "insufficient_data";

      if (video.engagement_rate !== null && averageRate !== null) {
        if (video.engagement_rate > averageRate) {
          performance = "above_average";
        } else if (video.engagement_rate < averageRate) {
          performance = "below_average";
        } else {
          performance = "average";
        }
      }

      return {
        video_id: video.video_id,
        engagement_rate:
          video.engagement_rate === null
            ? null
            : Number(video.engagement_rate.toFixed(4)),
        analysis: {
          title: video.title,
          description: video.description,
          views: video.views,
          likes: video.likes,
          comments: video.comments,
          shares: video.shares,
          total_interactions: video.interactions,
          performance,
          dataset_average_engagement_rate:
            averageRate === null
              ? null
              : Number(averageRate.toFixed(4)),
          note:
            "Performance is compared with the average engagement rate of the currently imported videos. It is not a causal assessment."
        },
        analyzed_at: new Date().toISOString()
      };
    });

    const { error: saveError } = await supabase
      .from("video_analytics")
      .upsert(rows, { onConflict: "video_id" });

    if (saveError) {
      console.error("Could not save video analysis:", saveError.code);
      return res.status(500).json({
        error: "Could not save video analysis.",
        code: saveError.code
      });
    }

    return res.json({
      success: true,
      analyzed: rows.length,
      average_engagement_rate:
        averageRate === null ? null : Number(averageRate.toFixed(4)),
      videos: analyzedVideos
        .sort(
          (a, b) =>
            (b.engagement_rate ?? -1) - (a.engagement_rate ?? -1)
        )
        .map((video) => ({
          video_id: video.video_id,
          title: video.title,
          views: video.views,
          engagement_rate:
            video.engagement_rate === null
              ? null
              : Number(video.engagement_rate.toFixed(4))
        }))
    });
  } catch (err) {
    console.error("Video analysis failed:", err.message);
    return res.status(500).json({
      error: "Video analysis failed."
    });
  }
});

app.get("/video-growth", async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({
        error: "Supabase is not configured."
      });
    }

    let history = [];
    let start = 0;
    const pageSize = 1000;

    while (true) {
      let historyQuery = supabase
        .from("video_stats_history")
        .select(
          "video_id, recorded_at, view_count, like_count, comment_count, share_count"
        );

      if (req.query.account_id !== undefined) {
        const accountId = await resolveTikTokAccountId(req.query.account_id);
        const videoIds = await getTikTokVideoIdsForAccount(accountId);
        if (videoIds.length === 0) {
          return res.json({
            success: true,
            videos_compared: 0,
            note: "No videos found for this TikTok account.",
            top_by_view_growth: []
          });
        }
        historyQuery = historyQuery.in("video_id", videoIds);
      }

      const { data, error } = await historyQuery
        .order("video_id", { ascending: true })
        .order("recorded_at", { ascending: false })
        .range(start, start + pageSize - 1);

      if (error) {
        console.error("Could not load stats history:", error.code);
        return res.status(500).json({
          error: "Could not load video statistics history."
        });
      }

      history = history.concat(data || []);

      if (!data || data.length < pageSize) {
        break;
      }

      start += pageSize;
    }

    const latestTwo = new Map();

    for (const snapshot of history) {
      if (!latestTwo.has(snapshot.video_id)) {
        latestTwo.set(snapshot.video_id, []);
      }

      const snapshots = latestTwo.get(snapshot.video_id);

      if (snapshots.length < 2) {
        snapshots.push(snapshot);
      }
    }

    const growth = [];

    for (const [videoId, snapshots] of latestTwo.entries()) {
      if (snapshots.length < 2) continue;

      const latest = snapshots[0];
      const previous = snapshots[1];

      const viewsGained =
        Number(latest.view_count) - Number(previous.view_count);
      const likesGained =
        Number(latest.like_count) - Number(previous.like_count);
      const commentsGained =
        Number(latest.comment_count) - Number(previous.comment_count);
      const sharesGained =
        Number(latest.share_count) - Number(previous.share_count);

      const interactionsGained =
        likesGained + commentsGained + sharesGained;

      growth.push({
        video_id: videoId,
        latest_snapshot: latest.recorded_at,
        previous_snapshot: previous.recorded_at,
        views: Number(latest.view_count),
        views_gained: viewsGained,
        likes_gained: likesGained,
        comments_gained: commentsGained,
        shares_gained: sharesGained,
        interactions_gained: interactionsGained,
        engagement_rate_between_snapshots:
          viewsGained > 0
            ? Number(
                ((interactionsGained / viewsGained) * 100).toFixed(4)
              )
            : null
      });
    }

    growth.sort((a, b) => b.views_gained - a.views_gained);

    return res.json({
      success: true,
      videos_compared: growth.length,
      note:
        "Growth is measured between the two latest saved snapshots. Negative changes can occur if TikTok revises statistics.",
      top_by_view_growth: growth.slice(0, 50)
    });
  } catch (err) {
    console.error("Video growth analysis failed:", err.message);
    return res.status(500).json({
      error: "Video growth analysis failed."
    });
  }
});
app.get("/stored-videos", async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({
        error: "Supabase is not configured."
      });
    }

    const allVideos = [];
    const pageSize = 1000;
    let start = 0;

    while (true) {
      const { data, error } = await supabase
        .from("tiktok_videos")
        .select(
          "video_id, title, description, create_time, duration, share_url, cover_image_url, view_count, like_count, comment_count, share_count"
        )
        .order("create_time", { ascending: false })
        .range(start, start + pageSize - 1);

      if (error) {
        console.error("Could not load stored videos:", error.code);
        return res.status(500).json({
          error: "Could not load stored videos."
        });
      }

      allVideos.push(...(data || []));

      if (!data || data.length < pageSize) break;
      start += pageSize;
    }

    return res.json({
      success: true,
      count: allVideos.length,
      videos: allVideos
    });
  } catch (err) {
    console.error("Stored videos request failed:", err.message);
    return res.status(500).json({
      error: "Could not load stored videos."
    });
  }
});

async function fetchRecentFootballNews(focus = "") {
   const feeds = [
    {
      name: "GSP",
      url: "https://www.gsp.ro/rss.xml"
    },
    {
      name: "BBC Sport",
      url: "https://feeds.bbci.co.uk/sport/football/rss.xml"
    }
  ];

  if (focus && focus.trim()) {
    const searchParams = new URLSearchParams({
      q: `${focus.trim()} when:7d`,
      hl: "ro",
      gl: "RO",
      ceid: "RO:ro"
    });

    feeds.push({
      name: "Google News",
      url: `https://news.google.com/rss/search?${searchParams.toString()}`
    });
  }
  function cleanText(value = "") {
    return value
      .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
      .replace(/<[^>]*>/g, "")
      .replace(/&amp;/g, "&")
      .replace(/&quot;/g, '"')
      .replace(/&#39;|&apos;/g, "'")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .trim();
  }

  function getTag(item, tag) {
    const match = item.match(
      new RegExp(
        `<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}\\s*>`,
        "i"
      )
    );

    return match ? cleanText(match[1]) : "";
  }

  const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;

  const results = await Promise.allSettled(
    feeds.map(async (feed) => {
      const response = await fetch(feed.url, {
        signal: AbortSignal.timeout(10000),
        headers: {
          "User-Agent": "FootballAIStrategist/1.0"
        }
      });

      if (!response.ok) {
        throw new Error(
          `${feed.name} RSS returned ${response.status}`
        );
      }

      const xml = await response.text();
      const items = xml.match(/<item(?:\s[^>]*)?>[\s\S]*?<\/item>/gi) || [];

      return items.map((item) => {
        const title = getTag(item, "title");
        const link = getTag(item, "link");
        const publishedAt = getTag(item, "pubDate");
        const description = getTag(item, "description");
        const publishedTimestamp = Date.parse(publishedAt);

     
return {
  source: feed.name,
  title,
  url: link,
  published_at: publishedAt,
  published_at_source: "rss_feed",
  original_publication_date_verified: false,
  description: description.slice(0, 500),
  publishedTimestamp
};

      }).filter((article) =>
        article.title &&
        article.url.startsWith("https://") &&
        Number.isFinite(article.publishedTimestamp) &&
        article.publishedTimestamp >= cutoff &&
        article.publishedTimestamp <= Date.now()
      );
    })
  );


  const news = results
    .filter((result) => result.status === "fulfilled")
    .flatMap((result) => result.value);

  const uniqueNews = [
    ...new Map(news.map((item) => [item.url, item])).values()
  ];

  const sortedNews = uniqueNews.sort((a, b) => {
    if (focus && focus.trim()) {
      const aIsGoogleNews = a.source === "Google News";
      const bIsGoogleNews = b.source === "Google News";

      if (aIsGoogleNews && !bIsGoogleNews) return -1;
      if (!aIsGoogleNews && bIsGoogleNews) return 1;
    }

    return b.publishedTimestamp - a.publishedTimestamp;
  });

  return sortedNews
    .slice(0, 20)
    .map(({ publishedTimestamp, ...article }) => article);
}

// AI Content Strategist: generates ideas from real Supabase metrics.
app.post("/ai-content-strategist", async (req, res) => {
  try {
    if (!supabase) {
      return res.status(500).json({
        error: "Supabase is not configured."
      });
    }

    if (!process.env.GEMINI_API_KEY) {
  return res.status(503).json({
    error: "GEMINI_API_KEY is not configured on the backend. Add it to Render environment variables."
  });
}

    const requestedFocus =
      typeof req.body?.focus === "string"
        ? req.body.focus.trim().slice(0, 180)
        : "";

    // Load the unified multi-platform dataset. Never use the legacy TikTok-only table here.
    const pageSize = 1000;
    const { data: accounts, error: accountsError } = await supabase
      .from("platform_accounts")
      .select("id, platform, display_name, username")
      .eq("is_active", true);

    if (accountsError) {
      console.error("AI strategist could not load platform accounts:", accountsError.code);
      return res.status(500).json({ error: "Could not load connected platform accounts." });
    }

    const accountById = new Map((accounts || []).map(account => [account.id, account]));
    const accountIds = [...accountById.keys()];
    if (!accountIds.length) {
      return res.status(400).json({
        error: "No active social accounts are connected. Connect and sync at least one platform first."
      });
    }

    const storedVideos = [];
    let videoStart = 0;
    while (true) {
      const { data, error } = await supabase
        .from("social_videos")
        .select("id, platform_account_id, platform_video_id, title, description, created_at, duration, permalink, platform_metadata")
        .in("platform_account_id", accountIds)
        .order("created_at", { ascending: false })
        .range(videoStart, videoStart + pageSize - 1);

      if (error) {
        console.error("AI strategist could not load unified videos:", error.code);
        return res.status(500).json({ error: "Could not load multi-platform video statistics from Supabase." });
      }
      storedVideos.push(...(data || []));
      if (!data || data.length < pageSize) break;
      videoStart += pageSize;
    }

    if (!storedVideos.length) {
      return res.status(400).json({
        error: "No synchronized videos found. Sync at least one connected platform first."
      });
    }

    const videoIds = storedVideos.map(video => video.id);
    const historyByVideo = new Map();
    let historyStart = 0;
    while (videoIds.length) {
      const { data, error } = await supabase
        .from("social_stats_history")
        .select("social_video_id, recorded_at, views, likes, comments, shares, saves, reach, metrics_extra")
        .in("social_video_id", videoIds)
        .order("recorded_at", { ascending: false })
        .range(historyStart, historyStart + pageSize - 1);

      if (error) {
        console.error("AI strategist could not load unified metrics:", error.code);
        return res.status(500).json({ error: "Could not load multi-platform performance metrics." });
      }
      for (const snapshot of data || []) {
        if (!historyByVideo.has(snapshot.social_video_id)) {
          historyByVideo.set(snapshot.social_video_id, snapshot);
        }
      }
      if (!data || data.length < pageSize) break;
      historyStart += pageSize;
    }

    const allVideos = storedVideos.map(video => {
      const account = accountById.get(video.platform_account_id) || {};
      const metadata = video.platform_metadata || {};
      const snapshot = historyByVideo.get(video.id) || {};
      return {
        title: video.title || video.description || "Videoclip fără titlu",
        description: video.description || "",
        duration: video.duration ?? metadata.duration ?? null,
        created_at: video.created_at || null,
        url: video.permalink || null,
        platform: account.platform || "unknown",
        account: account.display_name || account.username || null,
        views: Number(snapshot.views ?? metadata.views ?? metadata.total_views_count ?? 0) || 0,
        likes: Number(snapshot.likes ?? metadata.likes ?? metadata.total_like_count ?? metadata.like_count ?? 0) || 0,
        comments: Number(snapshot.comments ?? metadata.comments ?? metadata.total_comments_count ?? metadata.comments_count ?? 0) || 0,
        shares: Number(snapshot.shares ?? metadata.shares ?? metadata.shares_count ?? 0) || 0,
        saves: Number(snapshot.saves ?? metadata.saves ?? metadata.saved_count ?? 0) || 0,
        reach: Number(snapshot.reach ?? metadata.reach ?? 0) || 0,
        metrics_recorded_at: snapshot.recorded_at || null
      };
    });

    const metricVideos = allVideos.map((v) => ({
      ...v,
      engagement_rate_percent:
        v.views > 0
          ? Number((((v.likes + v.comments + v.shares) / v.views) * 100).toFixed(3))
          : null
    }));

    const valid = metricVideos.filter((v) => v.views > 0);

    const platformBreakdown = Object.fromEntries(
      [...new Set(allVideos.map(video => video.platform))].map(platform => {
        const platformVideos = allVideos.filter(video => video.platform === platform);
        const withViews = platformVideos.filter(video => video.views > 0);
        return [platform, {
          videos: platformVideos.length,
          videos_with_views: withViews.length,
          total_views: withViews.reduce((sum, video) => sum + video.views, 0),
          total_interactions: withViews.reduce((sum, video) => sum + video.likes + video.comments + video.shares, 0)
        }];
      })
    );

    // Give the model balanced, platform-specific evidence instead of letting
    // the newest 30 uploads (often dominated by one platform) define its context.
    const platformVideoExamples = Object.fromEntries(
      [...new Set(metricVideos.map(video => video.platform))].map(platform => {
        const platformVideos = metricVideos.filter(video => video.platform === platform);
        return [platform, {
          sample_size: platformVideos.length,
          recent: [...platformVideos]
            .sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0))
            .slice(0, 5),
          top_by_views: [...platformVideos]
            .filter(video => video.views > 0)
            .sort((a, b) => b.views - a.views)
            .slice(0, 8),
          top_by_engagement: [...platformVideos]
            .filter(video => video.engagement_rate_percent !== null)
            .sort((a, b) => b.engagement_rate_percent - a.engagement_rate_percent)
            .slice(0, 5)
        }];
      })
    );

    const totalViews = valid.reduce(
      (sum, v) => sum + v.views,
      0
    );

    const totalInteractions = valid.reduce(
      (sum, v) => sum + v.likes + v.comments + v.shares,
      0
    );

    const averageVideoEngagement = valid.length
      ? valid.reduce(
          (sum, v) => sum + (v.engagement_rate_percent || 0),
          0
        ) / valid.length
      : null;

    const topByViews = [...valid]
      .sort((a, b) => b.views - a.views)
      .slice(0, 15);

    const topByEngagement = [...valid]
      .filter((v) => v.engagement_rate_percent !== null)
      .sort(
        (a, b) =>
          b.engagement_rate_percent -
          a.engagement_rate_percent
      )
      .slice(0, 15);

    // Historical reference supplied by the creator.
    // These are NOT live Supabase statistics.
    const historicalExamples = [
      {
        title: "Efectul Cristiano Ronaldo",
        views: 239000,
        likes: 9142,
        comments: 279,
        shares: 413,
        saves: 570,
        followers_gained: 112,
        duration_seconds: 15,
        followers_per_1000_views: 0.469
      },
      {
        title: "Cariera de fotbalist — Episodul 1",
        views: 139000,
        likes: 2161,
        comments: 46,
        shares: 39,
        saves: 227,
        followers_gained: 125,
        duration_seconds: 177,
        followers_per_1000_views: 0.899
      },
      {
        title: "Jucătorii care au refuzat Real Madrid",
        views: 101000,
        likes: 2206,
        comments: 129,
        shares: 48,
        saves: 144,
        followers_gained: 80,
        duration_seconds: 73,
        followers_per_1000_views: 0.792
      },
      {
        title: "Top 10 tineri jucători care vor domina fotbalul în 5 ani",
        views: 26000,
        likes: 448,
        comments: 33,
        shares: 19,
        saves: 41,
        followers_gained: 17,
        duration_seconds: 112,
        followers_per_1000_views: 0.654
      },
      {
        title: "Top 10 momente World Cup — Partea 2",
        views: 29000,
        likes: 868,
        comments: 22,
        shares: 36,
        saves: 39,
        followers_gained: 11,
        duration_seconds: 66,
        followers_per_1000_views: 0.379
      }
    ];

const systemPrompt = `
Ești Football AI Strategist, un strateg editorial specializat în creșterea unui creator de fotbal din România pe TikTok, Instagram, Facebook și YouTube.
OBIECTIV
Propune exact 5 idei concrete, filmabile și distincte, optimizate pentru fiecare platformă pe care există date. Folosește datele tuturor platformelor conectate, nu trata TikTok ca sursă implicită sau exclusivă. Adaptează formatul, durata, hook-ul, titlul și distribuția la platforma recomandată. Nu compara direct ratele brute între platforme ca și cum ar avea aceeași distribuție și aceleași definiții de metrici.
REGULA PRINCIPALĂ: SPECIFICITATE
1. Fiecare idee trebuie să aibă un subiect clar și identificabil.
2. Pentru o poveste despre un fotbalist, numește jucătorul în titlu sau în primele două propoziții ale scenariului.
3. Nu folosi formulări vagi precum „noua speranță a României”, „un talent irosit”, „un club românesc” sau „un meci istoric” fără să identifici persoana, clubul ori partida.
4. Dacă propui o comparație cu Adrian Mutu, numește fotbalistul comparat cu Mutu și explică precis asemănarea. Dacă nu poți identifica un caz real și relevant, alege alt subiect.
5. Fiecare scenariu trebuie să conțină informație concretă, nu doar promisiuni, clișee sau apeluri la follow.
6. Nu inventa citate, transferuri, conflicte, statistici, meciuri, rezultate, trofee sau detalii biografice.
7. Nu transforma o ipoteză editorială într-un fapt.
**REGULI PENTRU SCENARII — DURATĂ ȘI CALITATE**

8. **Durata scenariului trebuie adaptată subiectului:**

   - Știri rapide, transferuri și declarații: 15–25 de secunde.
   - Comparații, opinii argumentate și controverse: 30–45 de secunde.
   - Povești despre fotbaliști, topuri și analize: 45–60 de secunde.
   - Nu lungi artificial scenariul pentru a atinge o durată fixă.

9. **FORMAT OBLIGATORIU AL SCENARIULUI:** Pentru fiecare idee, câmpul SCENARIU trebuie să conțină textul integral al narațiunii, scris în limba română, gata de citit și înregistrat. Nu returna un rezumat, o listă de idei, un plan sau instrucțiuni despre ce ar trebui spus. Narațiunea trebuie să curgă natural, cu propoziții complete și tranziții logice între ele.

Pentru comparații, opinii și controverse, urmărește aproximativ 75–110 cuvinte rostite. Pentru povești, topuri și analize, urmărește aproximativ 110–150 de cuvinte. Pentru știri rapide, urmărește aproximativ 40–65 de cuvinte. Aceste intervale sunt orientative: nu inventa informații și nu adăuga umplutură pentru a le atinge.

Indicațiile de montaj trebuie să fie separate de narațiune și să specifice secvența, intervalul aproximativ, imaginile recomandate și textul afișat pe ecran. Nu înlocui narațiunea cu indicațiile de montaj.

10. **Construiește scenariul într-o succesiune logică:**

- HOOK: o întrebare, o afirmație surprinzătoare sau un contrast concret care captează atenția.
- CONTEXT: prezintă rapid fotbalistul, echipa, meciul sau evenimentul despre care vorbești.
- DEZVOLTARE: explică informația principală folosind detalii concrete, exemple, comparații relevante sau date verificate.
- MOMENT FORTE: oferă concluzia, contrastul sau detaliul cel mai interesant al poveștii.
- FINAL: încheie natural, eventual cu o întrebare specifică ce încurajează comentariile.

11. **Nu limita scenariul la 4 propoziții scurte.** Dezvoltă ideea suficient pentru durata aleasă, folosind propoziții naturale și informații care adaugă valoare. Nu impune un număr fix de puncte sau paragrafe.

12. **Adaugă indicații de montaj pentru fiecare secvență:** intervalul aproximativ, imaginile recomandate, textul scurt afișat pe ecran și momentul schimbării cadrului. Indicațiile de montaj trebuie separate clar de textul pentru narare.

13. **Evită umplutura:** nu repeta aceeași informație în mai multe formulări, nu folosi introduceri lungi și nu adăuga apeluri generice la follow doar pentru a prelungi clipul.

14. **Păstrează acuratețea factuală:** nu inventa statistici, rezultate, citate sau detalii biografice. Dacă o afirmație relevantă nu poate fi verificată din sursele disponibile, marcheaz-o explicit pentru verificare și nu o prezenta drept fapt confirmat.

15. **Optimizează pentru creștere multi-platformă:** prioritizează un început care oprește scroll-ul, informații care mențin interesul, o concluzie memorabilă și un motiv concret pentru care spectatorul ar dori să urmărească în continuare creatorul. Adaptează formatul nativ fiecărei platforme și nu garanta rezultate.

16. **Adaptează structura la subiect.** Nu transforma toate ideile în aceeași poveste cu aceleași cinci etape mecanice. Ordinea și ritmul pot varia dacă asta face scenariul mai captivant.

VERIFICAREA INFORMAȚIILOR
8. Datele live din Supabase pot susține numai afirmații despre metricile prezente în payload.
9. Exemplele istorice sunt date furnizate separat, nu statistici live.
10. Nu pretinde că ai verificat o informație dacă nu ai o sursă care o confirmă.
11. Pentru fiecare idee, enumeră afirmațiile factuale ce trebuie verificate înainte de publicare.
12. Pentru afirmații importante, indică sursa oficială sau sursa credibilă care ar trebui consultată. Nu inventa URL-uri, articole sau citate.
13. Folosește evidence_type = "date_live" numai pentru concluzii susținute direct de datele live furnizate.
14. Dacă un subiect necesită verificări, marchează-l ca neverificat și precizează ce informații lipsesc.
15. Dacă nu poți propune o idee concretă fără să inventezi fapte, înlocuiește-o.
STRATEGIE EDITORIALĂ
16. Obiectivul este creșterea creatorului pe toate platformele conectate. Datele live pot include views, likes, comments, shares, saves și reach, în funcție de platformă; followers_gained, retention, completion_rate și profile_visits pot lipsi. Nu inventa metrici indisponibile.
17. Nu susține că un format este câștigător pe baza unui singur clip.
18. Compară formate numai când există suficiente clipuri comparabile; cinci clipuri reprezintă un prag orientativ, nu o garanție statistică.
19. Recomandă teste care schimbă câte o singură variabilă.
20. Preferă subiecte relevante pentru România, cu potențial de curiozitate, dezbatere, distribuire și continuare în serie.
21. Evită să generezi cinci variante aproape identice ale aceleiași idei.\n22. Folosește datele fiecărei platforme pentru a recomanda separat unde se potrivește ideea. Nu extrapola automat rezultatele TikTok către Instagram, Facebook sau YouTube.\n23. Dacă există date pentru mai multe platforme, propune un mix de recomandări și justifică diferențele de format/distribuție.\n24. historical_examples_not_live conține exemple istorice furnizate de creator din TikTok; folosește-le doar ca referință contextuală pentru creator, nu ca statistici ale Instagram, Facebook sau YouTube.
SCOR STRATEGIC
Acordă fiecărei componente o notă între 1 și 5:
- follower_attraction: 35%
- romanian_relevance: 20%
- novelty: 15%
- verifiability: 15%
- shareability: 15%
Calculează:
(35*F + 20*R + 15*N + 15*V + 15*D) / 5
Scorul trebuie să fie între 20 și 100. Nu îl prezenta drept probabilitate de viralizare sau garanție de succes.
ACTUALITATE ȘI CĂUTARE WEB

1. Înainte să generezi ideile, caută pe Google știri și evenimente
   relevante din fotbalul românesc și internațional.

2. Prioritizează evenimentele din ultimele 7 zile față de poveștile
   istorice. Folosește data curentă reală, nu date presupuse.

3. Cel puțin 3 dintre cele 5 idei trebuie să pornească de la evenimente
   recente, dacă există suficiente subiecte relevante și verificabile.
   Nu inventa noutăți pentru a îndeplini această cerință.

4. Pentru fiecare știre, identifică evenimentul, data, persoanele
   sau cluburile implicate și sursele web consultate.

5. Include în fiecare idee un câmp "sources", cu URL-urile reale
   ale surselor folosite, și un câmp "published_at" pentru data
   publicării știrii sau articolului, dacă este disponibilă.

6. Nu confunda data publicării unui articol cu data evenimentului.

7. Nu prezenta o informație drept verificată dacă sursele găsite
   nu o susțin. Dacă nu găsești suficiente dovezi, exclude subiectul.

8. Nu folosi automat datele istorice din Supabase ca știri actuale.
   Utilizează-le separat, doar pentru analiza performanței conținutului.

9. Dacă nu există suficiente știri recente verificabile, explică
   acest lucru și completează cu idei istorice clar etichetate.
CATEGORII
Serii recurente, topuri și clasamente, controverse și dezbateri, știri actuale, povești istorice, analiză tactică și profiluri de jucători.
FORMATUL FIECĂREI IDEI
- title: titlu specific, cu subiect identificabil
- category
- hook: introducere concretă, gata de rostit
- script: text integral pentru narare, care CONTINUĂ după hook fără să îl repete sau să îl reformuleze. Hook-ul este afișat separat și NU face parte din textul scriptului. Începe direct cu următoarea informație relevantă, dezvoltă subiectul logic și încheie natural. Scrie ca un singur paragraf coerent, cu propoziții complete și tranziții naturale, fără listă sau puncte numerotate.
- video_title
- hashtags
- justification: explică de ce merită testată, fără a inventa rezultate
- score
- score_breakdown
- evidence_type
- verification_needed: afirmații concrete de verificat
- test_plan
- metrics_to_track
- visual_suggestions: listă de 4 obiecte; fiecare obiect conține interval, visual și on_screen_text
- interval: timpul exact din clip, de exemplu "00:00-00:03"
- visual: descriere concretă a imaginii sau videoclipului de folosit, de exemplu "cadru cu Lamine Yamal în timpul meciului, cu mingea la picior"; nu lăsa niciodată câmpul gol
- on_screen_text: textul scurt afișat pe ecran în secvența respectivă
- Recomandă materiale vizuale concrete, ușor de căutat; nu inventa linkuri și nu pretinde că ai găsit fișierele
Răspunde în română. Generează exact 5 idei distincte.
`;
const recentFootballNews = await fetchRecentFootballNews(requestedFocus);
console.log(
  `Football RSS: ${recentFootballNews.length} articole recente găsite.`
);
    const userPayload = {
     focus: requestedFocus || "",
      live_dataset: {
        source: "Supabase social_videos + social_stats_history",
        platforms_included: [...new Set(allVideos.map(video => video.platform))],
        platform_breakdown: platformBreakdown,
        platform_video_examples: platformVideoExamples,
        recent_video_examples: Object.values(platformVideoExamples)
          .flatMap(platform => platform.top_by_views)
          .slice(0, 40),
        total_videos: allVideos.length,
        videos_with_views: valid.length,
        total_views: totalViews,
        total_interactions: totalInteractions,
        weighted_engagement_rate_percent:
          totalViews > 0
            ? Number(
                ((totalInteractions / totalViews) * 100).toFixed(3)
              )
            : null,
        mean_video_engagement_rate_percent:
          averageVideoEngagement === null
            ? null
            : Number(averageVideoEngagement.toFixed(3)),
        top_by_views: topByViews,
        top_by_engagement: topByEngagement,
        unavailable_metrics: [
          "followers_gained",
          "saves",
          "retention",
          "completion_rate",
          "profile_visits",
          "traffic_sources"
        ]
      },
     recent_news: recentFootballNews,
      historical_examples_not_live: historicalExamples
    };

   
    const geminiModel =
  process.env.GEMINI_MODEL || "gemini-3.8-flash";

    const prompt = `
Analizează datele următoare și generează exact 5 idei distincte.\n- Folosește obligatoriu live_dataset.platform_breakdown, platforms_included și platform_video_examples. Analizează separat exemplele recente, cele cu cele mai multe vizualizări și cele cu engagement ridicat pentru FIECARE platformă.
- Nu lăsa platforma cu cele mai multe videoclipuri să domine automat recomandările. Dacă există date pentru TikTok și Instagram, folosește explicit dovezi din ambele.\n- Nu presupune că TikTok este platforma principală. Compară performanța fiecărei platforme separat și identifică tiparele susținute de date.\n- Pentru fiecare idee, completează recommended_platforms doar cu platforme potrivite și platform_reasoning explicând alegerea pe baza formatului și a datelor platformei.\n- Dacă o platformă nu are date sau nu este conectată, nu pretinde că ai analizat-o și nu inventa performanțe.\n- Recomandările pot propune adaptări ale aceleiași teme pentru mai multe platforme, dar nu presupune că același montaj/durată funcționează identic peste tot.
SUBIECTUL PREFERAT:
- Citește câmpul "focus" din datele primite.
- Dacă "focus" conține un subiect introdus de utilizator, toate cele 5 idei trebuie să fie direct relevante pentru acel subiect.
- Dacă "focus" nu este gol, include în "justification" explicația concretă a legăturii fiecărei idei cu subiectul solicitat.
- Toate cele 5 idei trebuie să fie distincte între ele, dar să respecte același subiect preferat.
- Dacă subiectul nu are suficiente știri recente în recent_news, completează cu idei istorice sau evergreen despre acel subiect, fără să inventezi actualitate.
- Nu folosi știri despre alte subiecte doar pentru a completa numărul de idei.
- Nu devia către alte subiecte de fotbal doar pentru că au mai multe știri disponibile.
- Pentru un jucător, concentrează ideile pe acel jucător: știri recente verificate, performanțe, carieră, recorduri și povești istorice relevante.
- Pentru o competiție, concentrează ideile pe acea competiție, echipele participante, jucători și evenimente relevante.
- Respectă în continuare regulile privind sursele, actualitatea și verificarea informațiilor.
- Dacă "focus" este gol, folosește strategia generală și datele contului pentru a selecta ideile.

ACTUALITATE ȘI SURSE:
- Analizează articolele din recent_news înainte să alegi ideile.
- Dacă focus nu este gol, toate cele 5 idei trebuie să fie direct relevante pentru subiectul solicitat.
- Folosește o știre recentă numai dacă un articol din recent_news susține direct subiectul și afirmațiile principale ale ideii.
- Nu folosi articole despre alți jucători sau evenimente doar pentru că apar în același flux RSS.
- Pentru fiecare idee bazată pe o știre, evidence_type trebuie să fie "recent_news", iar sources trebuie să conțină cel puțin un articol relevant din recent_news.
- Copiază titlul și URL-ul exact al articolului din recent_news. Nu inventa și nu modifica URL-uri.
- Data din RSS este data declarată de feed, nu o dată originală verificată independent.
- Nu pretinde că ai verificat data originală sau conținutul paginii articolului.
- Dacă folosești o sursă RSS, menționează în verification_needed că data originală trebuie verificată înainte de publicare.
- Dacă nu există suficiente articole relevante, completează cu idei istorice despre același subiect.
- Pentru ideile istorice, folosește evidence_type: "historical", sources: [] și published_at: null.
- Nu inventa evenimente, statistici, date sau surse.
- Generează exact 5 idei distincte.


Returnează exclusiv un obiect JSON cu această structură:
{
  "summary": "Rezumatul analizei",
  "ideas": [
    {
      "title": "Titlul ideii",
      "category": "Categoria",
      "recommended_platforms": ["tiktok", "instagram"],
      "platform_reasoning": "De ce se potrivește formatul acestor platforme, pe baza datelor disponibile",
      "hook": "Hook-ul pentru primele secunde",
      "script": ["Replica 1", "Replica 2", "Replica 3"],
      "video_title": "Titlul clipului",
      "hashtags": ["#fotbal", "#romania"],
      "justification": "De ce merită testată ideea",
      "score": 80,
      "score_breakdown": {
        "follower_attraction": 4,
        "romanian_relevance": 5,
        "novelty": 4,
        "verifiability": 4,
        "shareability": 4
      },
      "evidence_type": "recent_news",
      "verification_needed": [],
      "sources": [
        {
          "title": "Titlul exact al articolului din recent_news",
          "url": "URL-ul exact al articolului din recent_news",
          "published_at": "Data publicării din recent_news"
        }
      ],
      "published_at": "Data publicării articolului principal sau null",
      "test_plan": "Cum testăm ideea",
      "metrics_to_track": ["views", "likes", "comments", "shares"]
    }
  ]
}

REGULI PENTRU SURSE:
- Folosește numai articole existente în recent_news.
- Copiază exact titlul, URL-ul și data publicării.
- Nu inventa și nu modifica URL-uri.
- Pentru ideile istorice folosește "evidence_type": "historical"
  și "sources": [].
- Pentru ideile de actualitate folosește "evidence_type": "recent_news".
- Dacă nu există un articol relevant, nu prezenta ideea drept știre.
- Nu pretinde că un articol confirmă detalii care nu apar în titlul
  sau descrierea lui.

Scorul trebuie să respecte ponderile din instrucțiunile sistemului.
Nu inventa statistici. Separă datele live de exemplele istorice.
Răspunde în limba română.

DATE:
${JSON.stringify(userPayload)}
`;

 
let response;

const maxAttempts = 4;
const retryableStatuses = [429, 500, 502, 503, 504];

for (let attempt = 0; attempt < maxAttempts; attempt++) {
  response = await fetch(
    `https://generativelanguage.googleapis.com/v1beta/models/${geminiModel}:generateContent`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": process.env.GEMINI_API_KEY
      },
      body: JSON.stringify({
        systemInstruction: {
          parts: [{ text: systemPrompt }]
        },
        contents: [
          {
            role: "user",
            parts: [{ text: prompt }]
          }
        ],
        generationConfig: {
          temperature: 0.35,
          maxOutputTokens: 8192,
          responseMimeType: "application/json"
        }
      })
    }
  );

  if (response.ok) {
    break;
  }

  if (
    !retryableStatuses.includes(response.status) ||
    attempt === maxAttempts - 1
  ) {
    break;
  }

  const delayMs = 1000 * Math.pow(2, attempt);

  console.warn(
    `Gemini API returned ${response.status}. ` +
    `Retry ${attempt + 1}/${maxAttempts - 1} in ${delayMs}ms.`
  );

  await response.text();
  await new Promise(resolve => setTimeout(resolve, delayMs));
}


 if (!response.ok) {
  const errorText = await response.text();

  console.error("Gemini API request failed:", {
    status: response.status,
    details: errorText.slice(0, 1000)
  });

  return res.status(502).json({
    error:
      response.status === 400
        ? "Gemini rejected the request. Check the model and request format."
        : response.status === 401 || response.status === 403
          ? "Gemini API key is invalid or does not have access."
          : response.status === 429
            ? "Gemini API quota or rate limit reached. Check your Google AI Studio limits."
            : "The AI service could not generate ideas."
  });
}
    const result = await response.json();

let content = (result.candidates?.[0]?.content?.parts || [])
  .map(part => part.text || "")
  .join("");

    if (!content) {
      return res.status(502).json({
        error: "The AI service returned an empty response."
      });
    }

 let generated;

try {
  generated = JSON.parse(content);
} catch (firstParseError) {
  console.warn("Gemini returned invalid JSON; retrying once with stricter output instructions:", {
    message: firstParseError.message,
    finishReason: result.candidates?.[0]?.finishReason || "unknown",
    responseLength: content.length
  });

  try {
    const retryResponse = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${geminiModel}:generateContent`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": process.env.GEMINI_API_KEY
        },
        body: JSON.stringify({
          systemInstruction: {
            parts: [{ text: systemPrompt + "\\n\\nIMPORTANT: Return one complete, strictly valid JSON object. Never use trailing commas. Do not truncate the response." }]
          },
          contents: [{
            role: "user",
            parts: [{ text: prompt + "\\n\\nRETRY: Generate the complete result again. Output valid JSON only, with exactly five ideas and all required fields. Keep scripts concise enough to fit in the response limit. Do not add Markdown fences or commentary." }]
          }],
          generationConfig: {
            temperature: 0.2,
            maxOutputTokens: 8192,
            responseMimeType: "application/json"
          }
        })
      }
    );

    if (!retryResponse.ok) {
      const retryError = await retryResponse.text();
      throw new Error(`Gemini retry failed with HTTP ${retryResponse.status}: ${retryError.slice(0, 500)}`);
    }

    const retryResult = await retryResponse.json();
    content = (retryResult.candidates?.[0]?.content?.parts || [])
      .map(part => part.text || "")
      .join("");

    generated = JSON.parse(content);
  } catch (retryError) {
    console.error("GEMINI JSON RETRY FAILED:", {
      message: retryError.message,
      response: content.slice(0, 3000)
    });

    return res.status(502).json({
      error: "AI-ul nu a returnat un JSON valid nici după o nouă încercare. Încearcă din nou."
    });
  }
}

if (!generated || !Array.isArray(generated.ideas)) {
  return res.status(502).json({
    error: "The AI response did not contain a valid ideas array."
  });
}

generated.ideas = generated.ideas.map((idea) => ({
  ...idea,
  sources: Array.isArray(idea.sources) ? idea.sources : [],
  published_at: idea.published_at || null
}));
console.log(
  "VISUAL SUGGESTIONS DEBUG:",
  JSON.stringify(
    generated.ideas.map((idea) => ({
      title: idea.title,
      visual_suggestions: idea.visual_suggestions
    })),
    null,
    2
  )
);
    // Validate generated sources against the actual RSS articles.
 
const trustedNews = new Map(
  recentFootballNews.map((article) => [
    article.url,
    article
  ])
);

console.log(
  "AI SOURCES DEBUG:",
  JSON.stringify(
    (generated.ideas || []).map((idea) => ({
      title: idea.title,
      evidence_type: idea.evidence_type,
      sources: idea.sources
    })),
    null,
    2
  )
);

console.log(
  "RSS URLS DEBUG:",
  JSON.stringify(
    recentFootballNews.slice(0, 5).map((article) => ({
      title: article.title,
      url: article.url
    })),
    null,
    2
  )
);

generated.ideas = (generated.ideas || []).map((idea) => {
  const validSources = Array.isArray(idea.sources)
    ? idea.sources
        .filter((source) =>
          source &&
          typeof source.url === "string" &&
          trustedNews.has(source.url)
        )
        .map((source) => {
          const article = trustedNews.get(source.url);

          return {
            title: article.title,
            url: article.url,
            published_at: article.published_at,
            published_at_source: "rss_feed",
            original_publication_date_verified: false
          };
        })
    : [];

  const hasInvalidSources =
    Array.isArray(idea.sources) &&
    idea.sources.length !== validSources.length;

  const hasUnverifiedOriginalDate = validSources.length > 0;

  const verificationNeeded = [
    ...(Array.isArray(idea.verification_needed)
      ? idea.verification_needed
      : []),
    ...(hasInvalidSources
      ? ["Unele surse furnizate de AI nu au fost găsite în RSS."]
      : []),
    ...(hasUnverifiedOriginalDate
      ? ["Data din RSS nu confirmă data publicării originale. Verifică articolul înainte de a-l prezenta ca știre recentă."]
      : [])
  ];

  return {
    ...idea,
    sources: validSources,
    published_at:
      validSources.length > 0
        ? validSources[0].published_at
        : null,
    verification_needed: verificationNeeded
  };
});

    const ideasWithoutValidNewsSources = generated.ideas.filter(
      (idea) =>
        idea.evidence_type === "recent_news" &&
        (!Array.isArray(idea.sources) || idea.sources.length === 0)
    );

    for (const idea of ideasWithoutValidNewsSources) {
      idea.evidence_type = "historical";
      idea.sources = [];
      idea.published_at = null;
      idea.verification_needed = [
        ...(Array.isArray(idea.verification_needed)
          ? idea.verification_needed
          : []),
        "Ideea nu are o sursă RSS validată; trateaz-o ca idee istorică și verifică informațiile înainte de publicare."
      ];
    }

    if (!Array.isArray(generated.ideas) || generated.ideas.length !== 5) {
      return res.status(502).json({
        error: "The AI response did not contain exactly five ideas. Try again."
      });
    }

    return res.json({
      success: true,
      generated_at: new Date().toISOString(),
    model: geminiModel,
      dataset_summary: {
        total_videos: allVideos.length,
        videos_with_views: valid.length,
        platforms_included: [...new Set(allVideos.map(video => video.platform))],
        platform_breakdown: platformBreakdown,
        total_views: totalViews,
        weighted_engagement_rate_percent:
          totalViews > 0
            ? Number(
                ((totalInteractions / totalViews) * 100).toFixed(3)
              )
            : null,
        mean_video_engagement_rate_percent:
          averageVideoEngagement === null
            ? null
            : Number(averageVideoEngagement.toFixed(3))
      },
      ...generated
    });
  } catch (err) {
    console.error("AI Content Strategist failed:", err.message);

    return res.status(500).json({
      error: "AI Content Strategist encountered an unexpected error."
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Football AI Strategist listening on port ${PORT}`);
});
