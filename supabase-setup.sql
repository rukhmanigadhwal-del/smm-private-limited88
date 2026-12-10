-- SMM PRIVATE LIMITED: Supabase setup. Run once in Dashboard > SQL Editor. Safe to re-run.
-- PREREQUISITE: create the admin user first (Dashboard > Authentication > Users > Add user,
-- email rukhmanigadhwal@gmail.com, tick "Auto Confirm User"). Then run this script.

-- 1. ROLES -------------------------------------------------------------------
create table if not exists public.user_roles (
  user_id uuid not null references auth.users(id) on delete cascade,
  role    text not null check (role in ('admin','user')),
  primary key (user_id, role)
);
alter table public.user_roles enable row level security;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.user_roles where user_id = auth.uid() and role = 'admin')
$$;
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

drop policy if exists "read own role" on public.user_roles;
create policy "read own role" on public.user_roles for select to authenticated using (user_id = auth.uid());
-- Deliberately NO insert/update/delete policy: nobody can grant themselves admin from the browser.
revoke all on public.user_roles from anon;
grant select on public.user_roles to authenticated;

insert into public.user_roles (user_id, role)
select id, 'admin' from auth.users where lower(email) = 'rukhmanigadhwal@gmail.com'
on conflict do nothing;

-- 2. SUBMISSIONS -------------------------------------------------------------
create table if not exists public.seller_submissions (id uuid primary key default gen_random_uuid());
alter table public.seller_submissions
  add column if not exists listing_id  text,
  add column if not exists user_id     uuid default auth.uid() references auth.users(id) on delete cascade,
  add column if not exists seller_name text,
  add column if not exists gmail       text,
  add column if not exists ref_code    text,
  add column if not exists qr_path     text,
  add column if not exists upi_id      text,
  add column if not exists price       integer not null default 20,
  add column if not exists status      text not null default 'Pending',
  add column if not exists created_at  timestamptz not null default now();

alter table public.seller_submissions drop constraint if exists seller_submissions_status_chk;
alter table public.seller_submissions add constraint seller_submissions_status_chk
  check (status in ('Pending','Approved','Rejected'));
create unique index if not exists seller_submissions_listing_id_key on public.seller_submissions (listing_id);
create unique index if not exists seller_submissions_active_gmail on public.seller_submissions (lower(gmail)) where status <> 'Rejected';

alter table public.seller_submissions enable row level security;
drop policy if exists "seller insert own pending" on public.seller_submissions;
drop policy if exists "seller read own"           on public.seller_submissions;
drop policy if exists "admin read all"            on public.seller_submissions;
drop policy if exists "admin update"              on public.seller_submissions;
drop policy if exists "admin delete"              on public.seller_submissions;

create policy "seller insert own pending" on public.seller_submissions for insert to authenticated
  with check (user_id = auth.uid() and status = 'Pending' and price = 20);
create policy "seller read own" on public.seller_submissions for select to authenticated
  using (user_id = auth.uid());
create policy "admin read all" on public.seller_submissions for select to authenticated using (public.is_admin());
create policy "admin update"   on public.seller_submissions for update to authenticated
  using (public.is_admin()) with check (public.is_admin());
create policy "admin delete"   on public.seller_submissions for delete to authenticated using (public.is_admin());

revoke all on public.seller_submissions from anon;
grant select, insert, update, delete on public.seller_submissions to authenticated;

-- 3. REALTIME (RLS still applies: each user only receives rows they may read) ---
do $$ begin
  alter publication supabase_realtime add table public.seller_submissions;
exception when duplicate_object then null; end $$;

-- 4. STORAGE: private bucket, 2 MB, PNG/JPEG only ------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('seller-qr', 'seller-qr', false, 2097152, array['image/png','image/jpeg'])
on conflict (id) do update set public = false, file_size_limit = 2097152,
  allowed_mime_types = array['image/png','image/jpeg'];

drop policy if exists "qr insert own folder"   on storage.objects;
drop policy if exists "qr read own or admin"   on storage.objects;
drop policy if exists "qr update own folder"   on storage.objects;
drop policy if exists "qr delete own or admin" on storage.objects;

-- Files live at <user_id>/<file>. A seller can only touch their own folder.
create policy "qr insert own folder" on storage.objects for insert to authenticated
  with check (bucket_id = 'seller-qr' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "qr read own or admin" on storage.objects for select to authenticated
  using (bucket_id = 'seller-qr' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));
create policy "qr update own folder" on storage.objects for update to authenticated
  using (bucket_id = 'seller-qr' and (storage.foldername(name))[1] = auth.uid()::text)
  with check (bucket_id = 'seller-qr' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "qr delete own or admin" on storage.objects for delete to authenticated
  using (bucket_id = 'seller-qr' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));
