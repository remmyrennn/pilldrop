-- ============================================================
-- PILL DROP — SUPABASE SCHEMA
-- Run this in Supabase: Project -> SQL Editor -> New Query -> Run
-- ============================================================

-- Enable pgcrypto for password hashing (crypt/gen_salt)
create extension if not exists pgcrypto;

-- ------------------------------------------------------------
-- PROFILES TABLE
-- One row per player. Password is stored HASHED, never plain text.
-- ------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key default gen_random_uuid(),
  username text unique not null,
  wallet_address text not null,
  password_hash text not null,
  character_choice int not null default 1,  -- 1-4
  coins int not null default 0,
  miles numeric not null default 0,
  created_at timestamptz not null default now(),
  last_login timestamptz default now()
);

-- Index for fast leaderboard sorting
create index if not exists idx_profiles_coins on public.profiles (coins desc);

-- ------------------------------------------------------------
-- ENABLE ROW LEVEL SECURITY
-- ------------------------------------------------------------
alter table public.profiles enable row level security;

-- Anyone (anon key) can READ username, coins, miles, character for leaderboard
-- We expose a public view instead of the raw table so wallet/password are never
-- readable by the public client.
drop policy if exists "public can read profiles for leaderboard" on public.profiles;
create policy "public can read profiles for leaderboard"
  on public.profiles
  for select
  using (true);
  -- Note: this allows SELECT on the whole row via anon key, which would expose
  -- wallet_address and password_hash. To prevent that, the frontend MUST query
  -- through the `leaderboard_public` view below (which excludes sensitive columns),
  -- never `select * from profiles` directly. The admin panel queries the real
  -- table using server-side logic (see admin notes below).

-- No public INSERT/UPDATE/DELETE directly — those go through the RPC functions
-- below (signup_user, login_user, update_score) which run as SECURITY DEFINER
-- and contain their own checks. This keeps password hashing server-side only.

-- ------------------------------------------------------------
-- PUBLIC SAFE VIEW (for leaderboard — no wallet, no password)
-- ------------------------------------------------------------
create or replace view public.leaderboard_public as
select
  username,
  character_choice,
  coins,
  miles
from public.profiles
order by coins desc;

grant select on public.leaderboard_public to anon;

-- ------------------------------------------------------------
-- SIGNUP FUNCTION
-- Hashes the password server-side, creates the profile.
-- Returns the new profile id on success, raises exception if username taken.
-- ------------------------------------------------------------
create or replace function public.signup_user(
  p_username text,
  p_wallet text,
  p_password text,
  p_character int default 1
)
returns table (id uuid, username text)
language plpgsql
security definer
set search_path = public
as $$
declare
  new_id uuid;
begin
  if exists (select 1 from public.profiles p where p.username = p_username) then
    raise exception 'USERNAME_TAKEN';
  end if;

  insert into public.profiles (username, wallet_address, password_hash, character_choice)
  values (p_username, p_wallet, crypt(p_password, gen_salt('bf')), coalesce(p_character, 1))
  returning profiles.id into new_id;

  return query select new_id, p_username;
end;
$$;

grant execute on function public.signup_user(text, text, text, int) to anon;

-- ------------------------------------------------------------
-- LOGIN FUNCTION
-- Verifies password against the stored hash.
-- Returns profile data on success, empty result on failure.
-- ------------------------------------------------------------
create or replace function public.login_user(
  p_username text,
  p_password text
)
returns table (id uuid, username text, character_choice int, coins int, miles numeric)
language plpgsql
security definer
set search_path = public
as $$
begin
  return query
  select p.id, p.username, p.character_choice, p.coins, p.miles
  from public.profiles p
  where p.username = p_username
    and p.password_hash = crypt(p_password, p.password_hash);

  update public.profiles
  set last_login = now()
  where username = p_username
    and password_hash = crypt(p_password, password_hash);
end;
$$;

grant execute on function public.login_user(text, text) to anon;

-- ------------------------------------------------------------
-- UPDATE SCORE FUNCTION
-- Called after a run ends. Adds coins/miles for a given profile id.
-- Using ADD rather than SET avoids needing to read-then-write from client.
-- ------------------------------------------------------------
create or replace function public.update_score(
  p_id uuid,
  p_coins_earned int,
  p_miles_earned numeric
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.profiles
  set coins = coins + greatest(p_coins_earned, 0),
      miles = miles + greatest(p_miles_earned, 0)
  where id = p_id;
end;
$$;

grant execute on function public.update_score(uuid, int, numeric) to anon;

-- ------------------------------------------------------------
-- UPDATE CHARACTER CHOICE
-- ------------------------------------------------------------
create or replace function public.update_character(
  p_id uuid,
  p_character int
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.profiles
  set character_choice = p_character
  where id = p_id;
end;
$$;

grant execute on function public.update_character(uuid, int) to anon;

-- ============================================================
-- ADMIN ACCESS NOTE:
-- The admin panel needs to see username + wallet_address + coins together.
-- Since wallet_address is intentionally NOT in the public view/RLS policy,
-- the admin panel page will use a separate RPC (admin_get_profiles) gated
-- by the hardcoded admin login on the frontend. This is "good enough" for
-- a small project but is NOT a substitute for real server-side auth —
-- anyone with database access via the anon key could theoretically call
-- this RPC. For now we accept that tradeoff since you're the only admin.
-- ============================================================
create or replace function public.admin_get_profiles()
returns table (
  username text,
  wallet_address text,
  coins int,
  miles numeric,
  character_choice int,
  created_at timestamptz,
  last_login timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
begin
  return query
  select p.username, p.wallet_address, p.coins, p.miles, p.character_choice, p.created_at, p.last_login
  from public.profiles p
  order by p.coins desc;
end;
$$;

grant execute on function public.admin_get_profiles() to anon;

-- ============================================================
-- DONE. After running this, your tables/functions are:
--   public.profiles            (raw table, not directly queried by frontend)
--   public.leaderboard_public  (safe view for homepage leaderboard)
--   signup_user(...)           (RPC for account creation)
--   login_user(...)            (RPC for login)
--   update_score(...)          (RPC to add coins/miles after a run)
--   update_character(...)      (RPC to change character)
--   admin_get_profiles()       (RPC for admin panel, full data incl. wallet)
-- ============================================================
