-- สมุดฟาร์มวัว: โครงฐานข้อมูลสำหรับซิงก์ (Supabase / Postgres)
-- วางทั้งไฟล์ใน Supabase > SQL Editor แล้วกด Run (รันซ้ำได้ ไม่พัง)
-- ไฟล์นี้ไม่มีรหัสลับ ส่งขึ้น GitHub ได้
-- ความปลอดภัยของข้อมูลอยู่ที่ Row Level Security (RLS) ด้านล่าง: ทุกตารางเปิด RLS
-- และคนที่ไม่ได้เป็นสมาชิกฟาร์มจะอ่านหรือเขียนอะไรไม่ได้เลย

-- ---------- ตาราง ----------

create table if not exists public.farms (
  id         uuid primary key default gen_random_uuid(),
  name       text not null default 'ฟาร์มของฉัน',
  created_by uuid not null default auth.uid() references auth.users(id),
  created_at timestamptz not null default now()
);

-- สมาชิกฟาร์ม: ขั้น 1 มีแค่เจ้าของ ขั้น 2 จะเพิ่ม editor / viewer โดยไม่ต้องแก้โครง
create table if not exists public.farm_members (
  farm_id uuid not null references public.farms(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role    text not null check (role in ('owner', 'editor', 'viewer')),
  primary key (farm_id, user_id)
);

-- ข้อมูลทุกอย่างของฟาร์ม เก็บเป็นรายการ (วัว ผสม สุขภาพ บัญชี แปลงหญ้า งานหญ้า รูป ตั้งค่า)
--   kind = ชนิดรายการ, id = รหัสรายการจากแอป, data = ตัวรายการ
--   t    = เวลาที่แก้ในเครื่องผู้ใช้ (มิลลิวินาที) ใช้ตัดสินว่าใครแก้ล่าสุด
--   updated_at = เวลาบนเซิร์ฟเวอร์ ใช้เป็นเข็มบอกว่าเครื่องไหนดึงข้อมูลถึงไหนแล้ว
--   deleted = true คือลบแล้ว (ไม่ลบจริง เพื่อให้เครื่องอื่นรู้ว่าถูกลบ)
create table if not exists public.records (
  farm_id    uuid not null references public.farms(id) on delete cascade,
  kind       text not null,
  id         text not null,
  data       jsonb not null default '{}'::jsonb,
  t          bigint not null default 0,
  updated_at timestamptz not null default now(),
  deleted    boolean not null default false,
  primary key (farm_id, kind, id)
);

create index if not exists records_pull_idx on public.records (farm_id, updated_at);

-- ---------- ฟังก์ชันช่วย ----------

-- ผู้ใช้ที่ล็อกอินอยู่เป็นสมาชิกของฟาร์มนี้ด้วยสิทธิ์ที่ระบุไหม
-- security definer เพื่อไม่ให้นโยบายของ farm_members วนเรียกตัวเอง
create or replace function public.is_member(fid uuid, roles text[] default array['owner', 'editor', 'viewer'])
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.farm_members m
    where m.farm_id = fid and m.user_id = auth.uid() and m.role = any (roles)
  );
$$;

-- สร้างฟาร์มพร้อมตั้งผู้เรียกเป็นเจ้าของ ในครั้งเดียว (แอปเรียกครั้งแรกที่เข้าสู่ระบบ)
create or replace function public.create_farm(farm_name text default 'ฟาร์มของฉัน')
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  fid uuid;
begin
  if auth.uid() is null then
    raise exception 'ต้องเข้าสู่ระบบก่อน';
  end if;
  insert into public.farms (name, created_by) values (farm_name, auth.uid()) returning id into fid;
  insert into public.farm_members (farm_id, user_id, role) values (fid, auth.uid(), 'owner');
  return fid;
end;
$$;

revoke all on function public.create_farm(text) from public, anon;
grant execute on function public.create_farm(text) to authenticated;

-- ตัวกันเขียนทับของเก่า: ถ้าที่ส่งมาแก้เมื่อก่อนฉบับในระบบ (t น้อยกว่า) ให้ข้าม
-- และตั้ง updated_at เป็นเวลาเซิร์ฟเวอร์เสมอ
create or replace function public.records_guard()
returns trigger
language plpgsql
as $$
begin
  if tg_op = 'UPDATE' and new.t < old.t then
    return null;
  end if;
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists records_guard on public.records;
create trigger records_guard
  before insert or update on public.records
  for each row execute function public.records_guard();

-- ---------- สิทธิ์ (RLS) ----------

alter table public.farms        enable row level security;
alter table public.farm_members enable row level security;
alter table public.records      enable row level security;

revoke all on public.farms, public.farm_members, public.records from anon;

-- เปิดให้ผู้ที่ล็อกอินเรียกผ่าน API ได้เท่าที่จำเป็นเท่านั้น (ส่วนสิทธิ์รายแถวคุมด้วย RLS ด้านล่าง)
-- ต้องมีบรรทัดเหล่านี้ เพราะโปรเจกต์ที่ปิด "Grant API access to new tables automatically"
-- จะไม่ให้สิทธิ์ตารางใหม่อัตโนมัติ
grant usage on schema public to authenticated;
grant select, update, delete on public.farms        to authenticated;
grant select                 on public.farm_members to authenticated;
grant select, insert, update on public.records      to authenticated;
grant execute on function public.is_member(uuid, text[]) to authenticated;

drop policy if exists farms_select on public.farms;
create policy farms_select on public.farms
  for select to authenticated using (public.is_member(id));

drop policy if exists farms_update on public.farms;
create policy farms_update on public.farms
  for update to authenticated
  using (public.is_member(id, array['owner']))
  with check (public.is_member(id, array['owner']));

drop policy if exists farms_delete on public.farms;
create policy farms_delete on public.farms
  for delete to authenticated using (public.is_member(id, array['owner']));

-- เห็นเฉพาะแถวของตัวเอง (ไว้ให้แอปรู้ว่าเป็นสมาชิกฟาร์มไหนและมีสิทธิ์อะไร)
-- รายชื่อสมาชิกทั้งฟาร์มให้เจ้าของดูผ่านฟังก์ชัน farm_members_list ด้านล่างแทน
drop policy if exists members_select on public.farm_members;
create policy members_select on public.farm_members
  for select to authenticated using (user_id = auth.uid());

drop policy if exists records_select on public.records;
create policy records_select on public.records
  for select to authenticated using (public.is_member(farm_id));

drop policy if exists records_insert on public.records;
create policy records_insert on public.records
  for insert to authenticated
  with check (public.is_member(farm_id, array['owner', 'editor']));

drop policy if exists records_update on public.records;
create policy records_update on public.records
  for update to authenticated
  using (public.is_member(farm_id, array['owner', 'editor']))
  with check (public.is_member(farm_id, array['owner', 'editor']));

-- ไม่มีนโยบายลบจริงของ records: แอปใช้การทำเครื่องหมาย deleted แทน

-- ---------- ที่เก็บรูป ----------
-- รูปเก็บเป็นไฟล์ในที่เก็บส่วนตัว "photos" โดยโฟลเดอร์แรกของพาธคือรหัสฟาร์ม
-- เช่น <farm_id>/<รหัสวัว>.jpg แล้วสิทธิ์ผูกกับการเป็นสมาชิกฟาร์มนั้น

insert into storage.buckets (id, name, public)
values ('photos', 'photos', false)
on conflict (id) do nothing;

drop policy if exists photos_select on storage.objects;
create policy photos_select on storage.objects
  for select to authenticated
  using (bucket_id = 'photos' and public.is_member(((storage.foldername(name))[1])::uuid));

drop policy if exists photos_insert on storage.objects;
create policy photos_insert on storage.objects
  for insert to authenticated
  with check (bucket_id = 'photos' and public.is_member(((storage.foldername(name))[1])::uuid, array['owner', 'editor']));

drop policy if exists photos_update on storage.objects;
create policy photos_update on storage.objects
  for update to authenticated
  using (bucket_id = 'photos' and public.is_member(((storage.foldername(name))[1])::uuid, array['owner', 'editor']))
  with check (bucket_id = 'photos' and public.is_member(((storage.foldername(name))[1])::uuid, array['owner', 'editor']));

drop policy if exists photos_delete on storage.objects;
create policy photos_delete on storage.objects
  for delete to authenticated
  using (bucket_id = 'photos' and public.is_member(((storage.foldername(name))[1])::uuid, array['owner', 'editor']));

-- ---------- สมาชิกฟาร์ม (ขั้น 2: เจ้าของเพิ่ม เปลี่ยนสิทธิ์ ลบสมาชิก) ----------
-- ทุกฟังก์ชันเช็กก่อนว่าผู้เรียกเป็นเจ้าของฟาร์มนั้น ถ้าไม่ใช่จะ raise 'forbidden'
-- บัญชีของสมาชิกต้องสร้างไว้ก่อนใน Supabase (Authentication > Users) เจ้าของแค่ "เพิ่มอีเมลเข้าฟาร์ม"
-- เจ้าของถูกเปลี่ยนสิทธิ์หรือลบผ่านฟังก์ชันเหล่านี้ไม่ได้
-- สิทธิ์ editor/viewer บังคับที่นโยบาย records ด้านบนอยู่แล้ว: viewer อ่านได้อย่างเดียว

create or replace function public.farm_members_list(fid uuid)
returns table (user_id uuid, email text, role text, last_sign_in_at timestamptz)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_member(fid, array['owner']) then
    raise exception 'forbidden';
  end if;
  return query
    select m.user_id, u.email::text, m.role, u.last_sign_in_at
    from public.farm_members m
    join auth.users u on u.id = m.user_id
    where m.farm_id = fid
    order by (m.role = 'owner') desc, u.email;
end;
$$;

create or replace function public.add_member(fid uuid, member_email text, member_role text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target uuid;
begin
  if not public.is_member(fid, array['owner']) then
    raise exception 'forbidden';
  end if;
  if member_role not in ('editor', 'viewer') then
    raise exception 'bad_role';
  end if;
  select id into target from auth.users
    where lower(email) = lower(trim(member_email)) limit 1;
  if target is null then
    raise exception 'member_not_found';
  end if;
  if exists (select 1 from public.farm_members where farm_id = fid and user_id = target) then
    raise exception 'already_member';
  end if;
  insert into public.farm_members (farm_id, user_id, role) values (fid, target, member_role);
end;
$$;

create or replace function public.set_member_role(fid uuid, target uuid, new_role text)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_member(fid, array['owner']) then
    raise exception 'forbidden';
  end if;
  if new_role not in ('editor', 'viewer') then
    raise exception 'bad_role';
  end if;
  update public.farm_members set role = new_role
    where farm_id = fid and user_id = target and role <> 'owner';
  if not found then
    raise exception 'member_not_found';
  end if;
end;
$$;

create or replace function public.remove_member(fid uuid, target uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_member(fid, array['owner']) then
    raise exception 'forbidden';
  end if;
  delete from public.farm_members
    where farm_id = fid and user_id = target and role <> 'owner';
  if not found then
    raise exception 'member_not_found';
  end if;
end;
$$;

revoke all on function public.farm_members_list(uuid)            from public, anon;
revoke all on function public.add_member(uuid, text, text)       from public, anon;
revoke all on function public.set_member_role(uuid, uuid, text)  from public, anon;
revoke all on function public.remove_member(uuid, uuid)          from public, anon;
grant execute on function public.farm_members_list(uuid)           to authenticated;
grant execute on function public.add_member(uuid, text, text)      to authenticated;
grant execute on function public.set_member_role(uuid, uuid, text) to authenticated;
grant execute on function public.remove_member(uuid, uuid)         to authenticated;

-- ---------- ให้เครื่องอื่นเห็นการเปลี่ยนแปลงทันที (Realtime) ----------
do $$
begin
  alter publication supabase_realtime add table public.records;
exception when duplicate_object then
  null;
end;
$$;
