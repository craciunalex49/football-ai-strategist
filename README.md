# Football AI Strategist

Football creator analytics dashboard with a gradual migration from the original TikTok-only data model to a unified multi-platform data model.

## Current development branch

The multi-platform work is isolated on `feature/multi-platform-backend`. The production `main` branch and Render deployment are not changed by this branch.

## Architecture

- Frontend: static HTML, CSS and JavaScript in `index.html`.
- Backend: Node.js and Express in `server.js`.
- Database: Supabase.
- Token encryption: AES-256-GCM in `lib/token-crypto.js`.
- Account-scoped token storage: `lib/platform-token-store.js`.
- TikTok token refresh: `lib/tiktok-token-provider.js`.

## Unified Supabase tables

- `platform_accounts`: one row per connected platform account.
- `platform_tokens`: encrypted access and refresh tokens, linked to an account.
- `social_videos`: normalized video records for all platforms.
- `social_stats_history`: timestamped video metrics.
- `social_analytics`: normalized analytics output.
- `platform_stats_history`: account-level follower and view snapshots.

The original TikTok tables remain in place for backward compatibility while the migration proceeds. The unified schema is versioned in `supabase/migrations/20261128_multi_platform_schema.sql`.

## Backend endpoints

- `GET /platform-health`: check availability of all six unified Supabase tables.
- `POST /auth/login`, `GET /auth/session`, `POST /auth/logout`: private dashboard session.
- `GET /oauth/facebook` and `GET /auth/facebook/callback`: Facebook Pages OAuth.
- `GET /sync-facebook`: import Facebook Page videos and available metrics.
- `GET /oauth/instagram` and `GET /auth/instagram/callback`: Instagram professional-account OAuth.
- `GET /sync-instagram`: import Instagram media and available engagement metrics.
- `GET /oauth/youtube` and `GET /auth/youtube/callback`: YouTube read-only OAuth.
- `GET /sync-youtube`: import uploaded YouTube videos and their available statistics.
- `GET /platform-accounts`: list connected platform accounts (no tokens returned).
- `GET /platform-overview`: aggregate connected accounts, videos and latest saved metrics.
- `GET /platform-videos?platform=tiktok`: list normalized videos and their latest saved metrics.
- `GET /platform-videos?platform=tiktok&account_id=<id>`: list videos for one TikTok account.
- `GET /oauth`: start TikTok OAuth.
- `GET /videos`: retrieve TikTok videos for the most recently connected account (or `?account_id=<id>`).
- `GET /sync-videos`: sync TikTok videos for the most recently connected account (or `?account_id=<id>`).

The dashboard includes a password-protected login, unified overview, platform navigation and a TikTok account selector. YouTube OAuth and video/statistics sync are implemented but require Google Cloud credentials before live testing. Instagram professional-account OAuth and media sync use Meta's Unified Login for new apps. The user selects a business portfolio and Instagram professional assets; the integration stores the returned system-user token and discovers assigned Instagram accounts. The configuration ID is supplied through `INSTAGRAM_CONFIG_ID`. Facebook Pages OAuth and video sync remain a separate integration. Both require Meta app credentials and the relevant permissions to be available for the app user. Instagram media fields vary by media type; unavailable metrics remain zero/empty rather than being estimated. The dashboard intentionally does not display fabricated data.

## Required backend environment variables

Existing deployment variables remain required as applicable:

- `SUPABASE_URL`
- `SUPABASE_SECRET_KEY`
- `TOKEN_ENCRYPTION_KEY` — exactly 64 hexadecimal characters (32 bytes).
- TikTok OAuth variables: `TIKTOK_CLIENT_KEY`, `TIKTOK_CLIENT_SECRET`, `TIKTOK_REDIRECT_URI`, `SESSION_SECRET`.
- Dashboard access: `DASHBOARD_ACCESS_PASSWORD` (choose a long, unique password).
- Facebook OAuth variables: `FACEBOOK_APP_ID`, `FACEBOOK_APP_SECRET`, `FACEBOOK_REDIRECT_URI`.
- Instagram OAuth variables: `INSTAGRAM_CONFIG_ID` (the configuration ID from Meta's API setup with Unified Login) and `INSTAGRAM_REDIRECT_URI`. Instagram reuses `FACEBOOK_APP_ID` and `FACEBOOK_APP_SECRET`.
- YouTube OAuth variables: `YOUTUBE_CLIENT_ID`, `YOUTUBE_CLIENT_SECRET`, `YOUTUBE_REDIRECT_URI`.

For Facebook, configure the **Facebook Login** product in your Meta app (Instagram Unified Login is a separate login configuration and does not automatically enable Facebook Login). Register the exact valid OAuth redirect URI `https://football-ai-strategist-api.onrender.com/auth/facebook/callback` and set `FACEBOOK_REDIRECT_URI` to that same value in Render. The OAuth flow requests `pages_show_list`, `pages_read_engagement`, and `pages_read_user_content`. Authorize with a Facebook user who can access at least one Page; the integration imports Pages returned by `/me/accounts`, not personal profiles. Meta App Review/Advanced Access may be required before people outside the app's roles can connect. The current integration is read-only and targets Facebook Pages.

For Instagram, use **API setup with Unified Login** for this newly created Meta app. Register the exact callback URI `https://football-ai-strategist-api.onrender.com/auth/instagram/callback` in the Unified Login setup, save the configuration, and copy its Configuration ID into `INSTAGRAM_CONFIG_ID` on Render. The OAuth flow sends `config_id` (not a comma-separated `scope` list), exchanges the authorization code for the returned system-user token, and discovers selected professional accounts through `/me/assigned_instagram_accounts`. The selected business portfolio must have the Instagram professional account assigned as an asset and the configuration must include the permissions required for reading profile/media and insights. System-user token expiry is handled as non-expiring by the current token store; rotate/revoke it from Meta if access must be withdrawn.

For YouTube, enable **YouTube Data API v3** in the Google Cloud project, configure the OAuth consent screen, create an OAuth client ID with application type **Web application**, and add this exact authorized redirect URI: `https://football-ai-strategist-api.onrender.com/auth/youtube/callback`. Set the three Render environment variables `YOUTUBE_CLIENT_ID`, `YOUTUBE_CLIENT_SECRET`, and `YOUTUBE_REDIRECT_URI` (the same exact callback URL). Publish the OAuth app or add the Google accounts that will connect as test users while it remains in Testing. The requested scope is read-only: `https://www.googleapis.com/auth/youtube.readonly`.

Use `.env.example` as the environment-variable checklist. Keep all secrets on the backend host. Set `DASHBOARD_ACCESS_PASSWORD` and `SESSION_SECRET` in Render before opening the dashboard; the browser uses a signed bearer session held only in sessionStorage for the current browser tab. This avoids third-party-cookie blocking between GitHub Pages and the Render API. API routes are protected except health checks, login, and OAuth callbacks. Never expose the Supabase secret key, TikTok client secret or token encryption key in the frontend or repository.

## Tests

Run locally with Node.js 20 or later:

```bash
npm test
node --check server.js
```

GitHub Actions also checks backend syntax, frontend inline JavaScript syntax and the Node test suite on pushes to `feature/multi-platform-backend`.

## Deployment status

This branch is not deployed to Render. Validate CI, Supabase schema and real TikTok OAuth/sync behavior before merging or deploying. Do not copy branch-only code into production until those checks are complete.
