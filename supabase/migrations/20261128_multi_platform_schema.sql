-- Football AI Strategist: unified multi-platform schema
-- Safe to apply to a project where these tables do not exist yet.
-- Keep RLS enabled. Backend access uses the Supabase service-role/secret key;
-- never expose that key to the browser.

create table if not exists public.platform_accounts (
  id bigint generated always as identity primary key,
  platform text not null check (platform in ('tiktok', 'instagram', 'facebook', 'youtube')),
  external_account_id text not null,
  username text,
  display_name text,
  avatar_url text,
  account_type text,
  connected_at timestamptz not null default now(),
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (platform, external_account_id)
);

create table if not exists public.platform_tokens (
  id bigint generated always as identity primary key,
  platform_account_id bigint not null unique
    references public.platform_accounts(id) on delete cascade,
  access_token_encrypted text not null,
  refresh_token_encrypted text,
  expires_at timestamptz,
  scopes text,
  updated_at timestamptz not null default now()
);

create table if not exists public.social_videos (
  id bigint generated always as identity primary key,
  platform_account_id bigint not null
    references public.platform_accounts(id) on delete cascade,
  platform_video_id text not null,
  title text,
  description text,
  created_at timestamptz,
  duration integer check (duration is null or duration >= 0),
  permalink text,
  thumbnail_url text,
  platform_metadata jsonb not null default '{}'::jsonb,
  imported_at timestamptz not null default now(),
  unique (platform_account_id, platform_video_id)
);

create table if not exists public.social_stats_history (
  id bigint generated always as identity primary key,
  social_video_id bigint not null
    references public.social_videos(id) on delete cascade,
  recorded_at timestamptz not null default now(),
  views bigint,
  likes bigint,
  comments bigint,
  shares bigint,
  reach bigint,
  saves bigint,
  metrics_extra jsonb not null default '{}'::jsonb,
  unique (social_video_id, recorded_at)
);

create table if not exists public.social_analytics (
  id bigint generated always as identity primary key,
  social_video_id bigint not null
    references public.social_videos(id) on delete cascade,
  engagement_rate numeric(10,4),
  analysis jsonb not null default '{}'::jsonb,
  analysis_type text not null default 'video',
  analyzed_at timestamptz not null default now()
);

create table if not exists public.platform_stats_history (
  id bigint generated always as identity primary key,
  platform_account_id bigint not null
    references public.platform_accounts(id) on delete cascade,
  recorded_at timestamptz not null default now(),
  followers bigint,
  following bigint,
  total_views bigint,
  metrics_extra jsonb not null default '{}'::jsonb,
  unique (platform_account_id, recorded_at)
);

create index if not exists idx_platform_accounts_platform_active
  on public.platform_accounts(platform, is_active);
create index if not exists idx_social_videos_account_created
  on public.social_videos(platform_account_id, created_at desc);
create index if not exists idx_social_stats_video_recorded
  on public.social_stats_history(social_video_id, recorded_at desc);
create index if not exists idx_social_analytics_video_analyzed
  on public.social_analytics(social_video_id, analyzed_at desc);
create index if not exists idx_platform_stats_account_recorded
  on public.platform_stats_history(platform_account_id, recorded_at desc);

alter table public.platform_accounts enable row level security;
alter table public.platform_tokens enable row level security;
alter table public.social_videos enable row level security;
alter table public.social_stats_history enable row level security;
alter table public.social_analytics enable row level security;
alter table public.platform_stats_history enable row level security;

comment on table public.platform_tokens is
  'Encrypted OAuth tokens. Access only from trusted backend code using the Supabase secret/service-role key.';
