-- PlusChat database migration 0002

-- 1. User profiles
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique
    check (char_length(username) between 3 and 30),
  display_name text not null default 'کاربر جدید'
    check (char_length(display_name) between 1 and 60),
  avatar_url text,
  created_at timestamptz not null default now()
);

-- 2. Conversations
create table public.conversations (
  id bigint generated always as identity primary key,
  title text,
  type text not null default 'private'
    check (type in ('private', 'group', 'channel')),
  created_by uuid not null default auth.uid()
    references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

-- 3. Conversation members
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

-- 4. Messages
create table public.messages (
  id bigint generated always as identity primary key,
  conversation_id bigint not null
    references public.conversations(id) on delete cascade,
  sender_id uuid not null default auth.uid()
    references auth.users(id) on delete cascade,
  body text not null
    check (char_length(body) between 1 and 10000),
  created_at timestamptz not null default now()
);

-- 5. Indexes
create index messages_conversation_created_idx
  on public.messages (conversation_id, created_at);

create index members_user_idx
  on public.conversation_members (user_id);

-- 6. Security helper functions
create function public.is_conversation_member(p_id bigint)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.conversation_members m
    where m.conversation_id = p_id
      and m.user_id = (select auth.uid())
  );
$$;

create function public.is_conversation_admin(p_id bigint)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.conversation_members m
    where m.conversation_id = p_id
      and m.user_id = (select auth.uid())
      and m.role in ('owner', 'admin')
  );
$$;

revoke all on function public.is_conversation_member(bigint) from public;
revoke all on function public.is_conversation_admin(bigint) from public;

grant execute on function public.is_conversation_member(bigint)
  to authenticated;
grant execute on function public.is_conversation_admin(bigint)
  to authenticated;

-- 7. Automatically make conversation creator its owner
create function public.add_conversation_owner()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.conversation_members
    (conversation_id, user_id, role)
  values
    (new.id, new.created_by, 'owner');

  return new;
end;
$$;

create trigger conversation_owner_after_insert
after insert on public.conversations
for each row execute function public.add_conversation_owner();

-- 8. Enable row level security
alter table public.profiles enable row level security;
alter table public.conversations enable row level security;
alter table public.conversation_members enable row level security;
alter table public.messages enable row level security;

-- 9. Profiles policies
create policy "profiles_read"
on public.profiles for select to authenticated
using (true);

create policy "profiles_insert"
on public.profiles for insert to authenticated
with check (id = (select auth.uid()));

create policy "profiles_update"
on public.profiles for update to authenticated
using (id = (select auth.uid()))
with check (id = (select auth.uid()));

-- 10. Conversations policies
create policy "conversations_read"
on public.conversations for select to authenticated
using (public.is_conversation_member(id));

create policy "conversations_create"
on public.conversations for insert to authenticated
with check (created_by = (select auth.uid()));

-- 11. Members policies
create policy "members_read"
on public.conversation_members for select to authenticated
using (public.is_conversation_member(conversation_id));

create policy "members_add"
on public.conversation_members for insert to authenticated
with check (public.is_conversation_admin(conversation_id));

-- 12. Messages policies
create policy "messages_read"
on public.messages for select to authenticated
using (public.is_conversation_member(conversation_id));

create policy "messages_send"
on public.messages for insert to authenticated
with check (
  sender_id = (select auth.uid())
  and public.is_conversation_member(conversation_id)
);

-- 13. Database permissions
grant select, insert, update on public.profiles to authenticated;

grant select, insert on public.conversations to authenticated;

grant select, insert on public.conversation_members to authenticated;

grant select, insert on public.messages to authenticated;
