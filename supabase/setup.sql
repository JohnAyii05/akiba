-- Akiba database setup. Paste all of this into Supabase > SQL Editor and click Run.
-- It creates one private row per user that holds that user's Akiba data.

create table if not exists public.akiba_state (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  data       jsonb not null,
  updated_at timestamptz not null default now()
);

-- Row Level Security: each signed-in user can only see and change their own row.
alter table public.akiba_state enable row level security;

drop policy if exists "akiba: read own"   on public.akiba_state;
drop policy if exists "akiba: insert own" on public.akiba_state;
drop policy if exists "akiba: update own" on public.akiba_state;
drop policy if exists "akiba: delete own" on public.akiba_state;

create policy "akiba: read own"   on public.akiba_state for select to authenticated using ((select auth.uid()) = user_id);
create policy "akiba: insert own" on public.akiba_state for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "akiba: update own" on public.akiba_state for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "akiba: delete own" on public.akiba_state for delete to authenticated using ((select auth.uid()) = user_id);

-- Signed-out visitors get no access at all; signed-in users go through the rules above.
revoke all on public.akiba_state from anon;
grant select, insert, update, delete on public.akiba_state to authenticated;
