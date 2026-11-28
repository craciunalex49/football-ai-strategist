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

The original TikTok tables remain in place for backward compatibility while the migration proceeds.

## Backend endpoints

- `GET /platform-health`: check availability of all six unified Supabase tables.
- `GET /platform-accounts`: list connected platform accounts (no tokens returned).
- `GET /platform-overview`: aggregate connected accounts, videos and latest saved metrics.
- `GET /platform-videos?platform=tiktok`: list normalized videos and their latest saved metrics.
- `GET /platform-videos?platform=tiktok&account_id=<id>`: list videos for one TikTok account.
- `GET /oauth`: start TikTok OAuth.
- `GET /videos`: retrieve TikTok videos for the most recently connected account (or `?account_id=<id>`).
- `GET /sync-videos`: sync TikTok videos for the most recently connected account (or `?account_id=<id>`).

The dashboard includes a unified overview, platform navigation and a TikTok account selector. Instagram, Facebook and YouTube data ingestion is not enabled yet; those platforms require their own developer app credentials, OAuth configuration, approved API permissions and platform-specific sync implementations. The dashboard intentionally does not display fabricated data.

## Required backend environment variables

Existing deployment variables remain required as applicable:

- `SUPABASE_URL`
- `SUPABASE_SECRET_KEY`
- `TOKEN_ENCRYPTION_KEY` — exactly 64 hexadecimal characters (32 bytes).
- TikTok OAuth variables: `TIKTOK_CLIENT_KEY`, `TIKTOK_CLIENT_SECRET`, `TIKTOK_REDIRECT_URI`, `SESSION_SECRET`.

Keep all secrets on the backend host. Never expose the Supabase secret key, TikTok client secret or token encryption key in the frontend or repository.

## Tests

Run locally with Node.js 20 or later:

```bash
npm test
node --check server.js
```

GitHub Actions also checks backend syntax, frontend inline JavaScript syntax and the Node test suite on pushes to `feature/multi-platform-backend`.

## Deployment status

This branch is not deployed to Render. Validate CI, Supabase schema and real TikTok OAuth/sync behavior before merging or deploying. Do not copy branch-only code into production until those checks are complete.
