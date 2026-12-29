-- PlusChat: profiles, conversations, members and messages

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null,
  display_name text not null default 'کاربر جدید',
  avatar_url text,
  created_at timestamptz not null default now()
);

create table public.conversations (
  id bigint generated always as identity primary key,
  title text,
  type text not null default 'private'
    check (type in ('private', 'group', 'channel')),
  created_by uuid not null default auth.uid()
    references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table public.conversation_members (
  conversation_id bigint not null
    references public.conversations(id) on delete cascade,
  user_id uuid not null
    references auth.users(id) on delete cascade,
  role text not null default 'member'
    check (role in ('owner', 'admin', 'member')),
  joined_at timestamptz not null default now(),
  primary key (conversation_id, user_id)
);

create table public.messages (
  id bigint generated always as identity primary key,
  conversation_id bigint not null
    references public.conversations(id) on delete cascade,
  sender_id uuid not null default auth.uid()
    references auth.users(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 10000),
  created_at timestamptz not null default now()
);

create index messages_conversation_created_idx
  on public.messages (conversation_id, created_at);

create index members_user_idx
  on public.conversation_members (user_id);

alter table public.profiles enable row level security;
alter table public.conversations enable row level security;
alter table public.conversation_members enable row level security;
alter table public.messages enable row level security;

create policy "profiles: signed in users can read"
on public.profiles for select to authenticated
using (true);

create policy "profiles: users can create own"
on public.profiles for insert to authenticated
with check ((select auth.uid()) = id);

create policy "profiles: users can update own"
on public.profiles for update to authenticated
using ((select auth.uid()) = id)
with check ((select auth.uid()) = id);

create policy "conversations: members can read"
on public.conversations for select to authenticated
using (
  exists (
    select 1 from public.conversation_members m
    where m.conversation_id = id
      and m.user_id = (select auth.uid())
  )
);

create policy "conversations: signed in users can create"
on public.conversations for insert to authenticated
with check ((select auth.uid()) = created_by);

create policy "members: members can read"
on public.conversation_members for select to authenticated
using (
  exists (
    select 1 from public.conversation_members m
    where m.conversation_id = conversation_id
      and m.user_id = (select auth.uid())
  )
);

create policy "messages: members can read"
on public.messages for select to authenticated
using (
  exists (
    select 1 from public.conversation_members m
    where m.conversation_id = conversation_id
      and m.user_id = (select auth.uid())
  )
);

create policy "messages: members can send"
on public.messages for insert to authenticated
with check (
  sender_id = (select auth.uid())
  and exists (
    select 1 from public.conversation_members m
    where m.conversation_id = conversation_id
      and m.user_id = (select auth.uid())
  )
);
