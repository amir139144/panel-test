-- ============================================================================
-- سامانه یکپارچه مدیریت امتحانات مدارس — اسکیمای امن Supabase (PostgreSQL)
-- ----------------------------------------------------------------------------
-- این فایل را در بخش SQL Editor پروژه Supabase خود یک‌بار اجرا کنید.
-- نکته: هیچ نام مدرسه، ایمیل یا کلید محرمانه‌ای در این فایل قرار ندارد.
-- ============================================================================

create extension if not exists pgcrypto;

-- ----------------------------------------------------------------------------
-- ۱. جدول کاربران مجاز پنل مدیریت (panel_users)
-- ----------------------------------------------------------------------------
create table if not exists public.panel_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique check (username ~ '^[a-z0-9._@-]{3,64}$'),
  email text not null unique,
  full_name text not null default '',
  role text not null default 'staff' check (role in ('owner', 'staff')),
  permissions jsonb not null default '{"exams":true,"seating":true,"schedule":true}'::jsonb,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

alter table public.panel_users enable row level security;

-- ----------------------------------------------------------------------------
-- ۲. توابع کمکی بررسی دسترسی (SECURITY DEFINER با search_path ثابت)
-- ----------------------------------------------------------------------------
create or replace function public.is_panel_user()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.panel_users pu
    where pu.user_id = auth.uid()
      and pu.is_active = true
  );
$$;

create or replace function public.is_panel_owner()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.panel_users pu
    where pu.user_id = auth.uid()
      and pu.is_active = true
      and pu.role = 'owner'
  );
$$;

create or replace function public.has_permission(p_key text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.panel_users pu
    where pu.user_id = auth.uid()
      and pu.is_active = true
      and (
        pu.role = 'owner'
        or coalesce((pu.permissions ->> p_key)::boolean, false) = true
      )
  );
$$;

revoke all on function public.is_panel_user() from public;
revoke all on function public.is_panel_owner() from public;
revoke all on function public.has_permission(text) from public;
grant execute on function public.is_panel_user() to authenticated;
grant execute on function public.is_panel_owner() to authenticated;
grant execute on function public.has_permission(text) to authenticated;

drop policy if exists "panel_users_read_self_or_owner" on public.panel_users;
create policy "panel_users_read_self_or_owner"
  on public.panel_users
  for select
  to authenticated
  using (user_id = auth.uid() or public.is_panel_owner());

drop policy if exists "panel_users_owner_write" on public.panel_users;
create policy "panel_users_owner_write"
  on public.panel_users
  for all
  to authenticated
  using (public.is_panel_owner())
  with check (public.is_panel_owner());

-- ----------------------------------------------------------------------------
-- ۳. جدول آزمون‌های ارسالی معلم‌ها (exam_submissions)
-- ----------------------------------------------------------------------------
create table if not exists public.exam_submissions (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  school_name text not null default '',
  grade text not null default '',
  subject text not null default '',
  exam_date text not null default '',
  exam_time text not null default '',
  duration text not null default '',
  designer text not null default '',
  question_count integer not null default 0 check (question_count >= 0 and question_count <= 500),
  total_score numeric(7,3) not null default 0 check (total_score >= 0 and total_score <= 500),
  target_score numeric(7,3) not null default 20 check (target_score >= 0 and target_score <= 500),
  page_count integer not null default 1 check (page_count >= 1 and page_count <= 200),
  docx_filename text not null default '' check (char_length(docx_filename) <= 260),
  docx_path text not null check (docx_path ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}/[0-9]+_[a-z0-9]+\.docx$'),
  json_path text not null check (json_path ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}/[0-9]+_[a-z0-9]+\.json$')
);

alter table public.exam_submissions enable row level security;

drop policy if exists "anon_insert_exam_submissions" on public.exam_submissions;
create policy "anon_insert_exam_submissions"
  on public.exam_submissions
  for insert
  to anon, authenticated
  with check (
    docx_path ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}/[0-9]+_[a-z0-9]+\.docx$'
    and json_path ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}/[0-9]+_[a-z0-9]+\.json$'
  );

drop policy if exists "admin_read_exam_submissions" on public.exam_submissions;
create policy "admin_read_exam_submissions"
  on public.exam_submissions
  for select
  to authenticated
  using (public.has_permission('exams'));

drop policy if exists "admin_delete_exam_submissions" on public.exam_submissions;
create policy "admin_delete_exam_submissions"
  on public.exam_submissions
  for delete
  to authenticated
  using (public.has_permission('exams'));

-- ----------------------------------------------------------------------------
-- ۴. باکت خصوصی Storage برای فایل‌های Word و JSON آزمون‌ها
-- ----------------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'exams',
  'exams',
  false,
  5242880,
  array['application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/json']
)
on conflict (id) do update
set public = excluded.public,
    file_size_limit = excluded.file_size_limit,
    allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "anon_upload_exam_files" on storage.objects;
create policy "anon_upload_exam_files"
  on storage.objects
  for insert
  to anon, authenticated
  with check (
    bucket_id = 'exams'
    and name ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}/[0-9]+_[a-z0-9]+\.(docx|json)$'
  );

drop policy if exists "admin_read_exam_files" on storage.objects;
create policy "admin_read_exam_files"
  on storage.objects
  for select
  to authenticated
  using (bucket_id = 'exams' and public.has_permission('exams'));

drop policy if exists "admin_delete_exam_files" on storage.objects;
create policy "admin_delete_exam_files"
  on storage.objects
  for delete
  to authenticated
  using (bucket_id = 'exams' and public.has_permission('exams'));

-- ----------------------------------------------------------------------------
-- ۵. جداول پنل استعلام دانش‌آموز (بدون دسترسی مستقیم SELECT برای کاربران ناشناس!)
-- ----------------------------------------------------------------------------
create table if not exists public.portal_settings (
  id integer primary key default 1 check (id = 1),
  portal_enabled boolean not null default false,
  school_name text not null default '',
  district_name text not null default '',
  exam_title text not null default '',
  digit_style text not null default 'fa' check (digit_style in ('fa', 'en')),
  students_published_at timestamptz,
  schedule_published_at timestamptz,
  updated_at timestamptz not null default now()
);

insert into public.portal_settings (id, portal_enabled)
values (1, false)
on conflict (id) do nothing;

alter table public.portal_settings enable row level security;

drop policy if exists "panel_manage_portal_settings" on public.portal_settings;
create policy "panel_manage_portal_settings"
  on public.portal_settings
  for all
  to authenticated
  using (public.has_permission('seating') or public.has_permission('schedule'))
  with check (public.has_permission('seating') or public.has_permission('schedule'));

create table if not exists public.student_exam_records (
  national_id text primary key check (national_id ~ '^[0-9]{10}$'),
  first_name text not null default '',
  last_name text not null default '',
  grade text not null default '',
  class_name text not null default '',
  seat_number integer not null check (seat_number >= 1),
  school_name text not null default '',
  exam_title text not null default '',
  updated_at timestamptz not null default now()
);

alter table public.student_exam_records enable row level security;

drop policy if exists "panel_manage_student_exam_records" on public.student_exam_records;
create policy "panel_manage_student_exam_records"
  on public.student_exam_records
  for all
  to authenticated
  using (public.has_permission('seating'))
  with check (public.has_permission('seating'));

create table if not exists public.published_exam_schedules (
  id uuid primary key default gen_random_uuid(),
  grade text not null default 'همه پایه‌ها',
  subject text not null,
  exam_date text not null,
  weekday text not null default '',
  start_time text not null default '',
  end_time text not null default '',
  duration integer check (duration is null or (duration > 0 and duration <= 600)),
  sort_order integer not null default 0,
  updated_at timestamptz not null default now()
);

create index if not exists idx_published_exam_schedules_grade
  on public.published_exam_schedules (grade, exam_date, sort_order);

alter table public.published_exam_schedules enable row level security;

drop policy if exists "panel_manage_published_exam_schedules" on public.published_exam_schedules;
create policy "panel_manage_published_exam_schedules"
  on public.published_exam_schedules
  for all
  to authenticated
  using (public.has_permission('schedule'))
  with check (public.has_permission('schedule'));

-- ----------------------------------------------------------------------------
-- ۶. تابع امن RPC برای استعلام تکی دانش‌آموز با کد ملی (جلوگیری از دریافت کل لیست)
-- ----------------------------------------------------------------------------
create or replace function public.lookup_student_exam_card(p_national_id text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  v_nid text;
  v_portal public.portal_settings%rowtype;
  v_student public.student_exam_records%rowtype;
  v_schedules jsonb;
begin
  v_nid := trim(coalesce(p_national_id, ''));
  if v_nid !~ '^[0-9]{10}$' then
    return jsonb_build_object('status', 'invalid');
  end if;

  select * into v_portal
  from public.portal_settings
  where id = 1;

  if not found or not v_portal.portal_enabled then
    return jsonb_build_object('status', 'disabled');
  end if;

  select * into v_student
  from public.student_exam_records
  where national_id = v_nid
  limit 1;

  if not found then
    return jsonb_build_object('status', 'not_found');
  end if;

  select coalesce(
    jsonb_agg(
      jsonb_build_object(
        'grade', s.grade,
        'subject', s.subject,
        'exam_date', s.exam_date,
        'weekday', s.weekday,
        'start_time', s.start_time,
        'end_time', s.end_time,
        'duration', s.duration
      )
      order by s.exam_date asc, s.sort_order asc, s.start_time asc
    ),
    '[]'::jsonb
  )
  into v_schedules
  from public.published_exam_schedules s
  where trim(s.grade) = trim(v_student.grade)
     or trim(s.grade) = ''
     or trim(s.grade) = 'همه پایه‌ها';

  return jsonb_build_object(
    'status', 'ok',
    'portal', jsonb_build_object(
      'school_name', v_portal.school_name,
      'district_name', v_portal.district_name,
      'exam_title', v_portal.exam_title,
      'digit_style', v_portal.digit_style
    ),
    'student', jsonb_build_object(
      'national_id', v_student.national_id,
      'first_name', v_student.first_name,
      'last_name', v_student.last_name,
      'grade', v_student.grade,
      'class_name', v_student.class_name,
      'seat_number', v_student.seat_number,
      'school_name', v_student.school_name,
      'exam_title', v_student.exam_title
    ),
    'schedules', v_schedules
  );
end;
$$;

revoke all on function public.lookup_student_exam_card(text) from public;
grant execute on function public.lookup_student_exam_card(text) to anon, authenticated;


-- ----------------------------------------------------------------------------
-- ۶.۵. تابع عمومی فقط برای نام مدرسه و اداره (بدون اطلاعات محرمانه — برای پر شدن خودکار پنل معلم)
-- ----------------------------------------------------------------------------
create or replace function public.get_public_school_info()
returns jsonb
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(
    (
      select jsonb_build_object(
        'school_name', ps.school_name,
        'district_name', ps.district_name,
        'exam_title', ps.exam_title,
        'digit_style', ps.digit_style
      )
      from public.portal_settings ps
      where ps.id = 1
      limit 1
    ),
    '{}'::jsonb
  );
$$;

revoke all on function public.get_public_school_info() from public;
grant execute on function public.get_public_school_info() to anon, authenticated;


-- ----------------------------------------------------------------------------
-- ۶.۸. ذخیره ابری کامل فضای کاری پنل مدیریت (همگام‌سازی بین سیستم‌های مختلف)
-- ----------------------------------------------------------------------------
-- هیچ دسترسی عمومی (anon) وجود ندارد؛ فقط کاربران فعال پنل با مجوز متناظر.
create table if not exists public.admin_workspace_state (
  key text primary key check (key in ('shared_settings', 'seating', 'schedule')),
  data jsonb not null default '{}'::jsonb check (pg_column_size(data) <= 4194304),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null
);

alter table public.admin_workspace_state enable row level security;

drop policy if exists "panel_workspace_read" on public.admin_workspace_state;
create policy "panel_workspace_read"
  on public.admin_workspace_state
  for select
  to authenticated
  using (
    (key = 'seating' and public.has_permission('seating'))
    or (key = 'schedule' and public.has_permission('schedule'))
    or (key = 'shared_settings' and (public.has_permission('seating') or public.has_permission('schedule')))
  );

drop policy if exists "panel_workspace_write" on public.admin_workspace_state;
create policy "panel_workspace_write"
  on public.admin_workspace_state
  for insert
  to authenticated
  with check (
    (key = 'seating' and public.has_permission('seating'))
    or (key = 'schedule' and public.has_permission('schedule'))
    or (key = 'shared_settings' and (public.has_permission('seating') or public.has_permission('schedule')))
  );

drop policy if exists "panel_workspace_update" on public.admin_workspace_state;
create policy "panel_workspace_update"
  on public.admin_workspace_state
  for update
  to authenticated
  using (
    (key = 'seating' and public.has_permission('seating'))
    or (key = 'schedule' and public.has_permission('schedule'))
    or (key = 'shared_settings' and (public.has_permission('seating') or public.has_permission('schedule')))
  )
  with check (
    (key = 'seating' and public.has_permission('seating'))
    or (key = 'schedule' and public.has_permission('schedule'))
    or (key = 'shared_settings' and (public.has_permission('seating') or public.has_permission('schedule')))
  );

-- ----------------------------------------------------------------------------
-- ۷. ثبت اولین مدیر ارشد (یک‌بار پس از ساخت کاربر در Authentication -> Users)
-- ----------------------------------------------------------------------------
-- ابتدا در پنل Supabase از بخش Authentication -> Users -> Add user یک کاربر بسازید
-- (مثلاً ایمیل admin@school.local با رمز قوی)، سپس UUID او را در دستور زیر بگذارید و اجرا کنید:
--
-- insert into public.panel_users (user_id, username, email, full_name, role, permissions, is_active)
-- values (
--   'PUT-AUTH-USER-UUID-HERE',
--   'admin',
--   'admin@school.local',
--   'مدیر مدرسه',
--   'owner',
--   '{"exams":true,"seating":true,"schedule":true}'::jsonb,
--   true
-- );
