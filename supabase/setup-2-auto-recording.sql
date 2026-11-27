-- Akiba step 2: automatic recording from the iPhone Shortcut.
-- Paste all of this into Supabase > SQL Editor and click Run. Safe to run more than once.

-- 1. A private key per user. The Shortcut sends it with each message so Akiba knows whose inbox it goes to.
create table if not exists public.akiba_tokens (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  token      text unique not null check (length(token) >= 24),
  created_at timestamptz not null default now()
);
alter table public.akiba_tokens enable row level security;
drop policy if exists "akiba tokens: own" on public.akiba_tokens;
create policy "akiba tokens: own" on public.akiba_tokens for all to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
revoke all on public.akiba_tokens from anon;
grant select, insert, update, delete on public.akiba_tokens to authenticated;

-- 2. The inbox: messages wait here until you review them in Akiba. Only you can read or clear yours.
create table if not exists public.akiba_inbox (
  id         bigint generated always as identity primary key,
  user_id    uuid not null references auth.users(id) on delete cascade,
  body       text not null check (length(body) <= 2000),
  created_at timestamptz not null default now()
);
alter table public.akiba_inbox enable row level security;
drop policy if exists "akiba inbox: read own"   on public.akiba_inbox;
drop policy if exists "akiba inbox: delete own" on public.akiba_inbox;
create policy "akiba inbox: read own"   on public.akiba_inbox for select to authenticated using ((select auth.uid()) = user_id);
create policy "akiba inbox: delete own" on public.akiba_inbox for delete to authenticated using ((select auth.uid()) = user_id);
revoke all on public.akiba_inbox from anon;
grant select, delete on public.akiba_inbox to authenticated;

-- 3. The only door the Shortcut can use: add one message, and only with a valid key.
--    It can't read anything, and it can't touch any other table.
create or replace function public.akiba_inbox_add(p_token text, p_body text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare uid uuid;
begin
  select t.user_id into uid from public.akiba_tokens t where t.token = p_token;
  if uid is null then raise exception 'Invalid Akiba key'; end if;
  if p_body is null or length(p_body) = 0 or length(p_body) > 2000 then raise exception 'Message missing or too long'; end if;
  if (select count(*) from public.akiba_inbox i where i.user_id = uid) >= 500 then raise exception 'Inbox full: open Akiba to review messages'; end if;
  insert into public.akiba_inbox (user_id, body) values (uid, p_body);
  return 'ok';
end;
$$;
revoke all on function public.akiba_inbox_add(text, text) from public;
grant execute on function public.akiba_inbox_add(text, text) to anon, authenticated;
