// Supabase Edge Function: admin-users
// Deploy with: supabase functions deploy admin-users
// Required secrets (automatically provided by Supabase runtime):
//   SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY
// Optional secret (recommended for production CORS restriction):
//   ALLOWED_ORIGIN=https://your-username.github.io
//   USERNAME_DOMAIN=school.local

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

type Role = 'owner' | 'staff';

interface Permissions {
  exams: boolean;
  seating: boolean;
  schedule: boolean;
}

function getCorsHeaders(req: Request): Record<string, string> {
  const allowedOrigin = (Deno.env.get('ALLOWED_ORIGIN') || '').trim();
  void req;
  return {
    'Access-Control-Allow-Origin': allowedOrigin || '*',
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Content-Type': 'application/json; charset=utf-8'
  };
}

function jsonResp(req: Request, status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: getCorsHeaders(req) });
}

function normalizeEmail(rawUsername: string): { username: string; email: string } | null {
  const clean = rawUsername.trim().toLowerCase();
  if (!/^[a-z0-9._@-]{3,64}$/.test(clean)) return null;
  const domain = (Deno.env.get('USERNAME_DOMAIN') || 'school.local').trim().toLowerCase();
  if (clean.includes('@')) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean)) return null;
    return { username: clean, email: clean };
  }
  return { username: clean, email: `${clean}@${domain}` };
}

function normalizePermissions(raw: unknown, role: Role): Permissions {
  if (role === 'owner') return { exams: true, seating: true, schedule: true };
  const p = (raw && typeof raw === 'object') ? (raw as Record<string, unknown>) : {};
  return {
    exams: Boolean(p.exams),
    seating: Boolean(p.seating),
    schedule: Boolean(p.schedule)
  };
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: getCorsHeaders(req) });
  }
  if (req.method !== 'POST') {
    return jsonResp(req, 405, { error: 'Method not allowed' });
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL') || '';
  const anonKey = Deno.env.get('SUPABASE_ANON_KEY') || '';
  const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') || '';
  if (!supabaseUrl || !anonKey || !serviceKey) {
    return jsonResp(req, 500, { error: 'Server environment variables are missing.' });
  }

  const authHeader = req.headers.get('Authorization') || '';
  if (!authHeader.startsWith('Bearer ')) {
    return jsonResp(req, 401, { error: 'Unauthorized' });
  }

  // Verify caller JWT with anon client
  const userClient = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authHeader } },
    auth: { persistSession: false, autoRefreshToken: false }
  });
  const { data: userData, error: userErr } = await userClient.auth.getUser();
  if (userErr || !userData?.user) {
    return jsonResp(req, 401, { error: 'Invalid or expired session.' });
  }
  const callerId = userData.user.id;

  // Admin client (server-only)
  const adminClient = createClient(supabaseUrl, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false }
  });

  // Verify caller is an active owner in public.panel_users
  const { data: callerRow, error: callerErr } = await adminClient
    .from('panel_users')
    .select('user_id, role, is_active')
    .eq('user_id', callerId)
    .maybeSingle();

  if (callerErr || !callerRow || !callerRow.is_active || callerRow.role !== 'owner') {
    return jsonResp(req, 403, { error: 'فقط مدیر ارشد فعال اجازه مدیریت کاربران را دارد.' });
  }

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return jsonResp(req, 400, { error: 'بدنه درخواست JSON نامعتبر است.' });
  }

  const action = String(body.action || '');

  if (action === 'list') {
    const { data, error } = await adminClient
      .from('panel_users')
      .select('user_id, username, email, full_name, role, permissions, is_active, created_at')
      .order('created_at', { ascending: false });
    if (error) return jsonResp(req, 500, { error: 'خطا در خواندن لیست کاربران.' });
    return jsonResp(req, 200, { users: data || [] });
  }

  if (action === 'create') {
    const idPair = normalizeEmail(String(body.username || ''));
    if (!idPair) {
      return jsonResp(req, 400, { error: 'نام کاربری نامعتبر است (۳ تا ۶۴ کاراکتر انگلیسی، عدد، نقطه، خط تیره یا ایمیل).' });
    }
    const fullName = String(body.full_name || '').trim().slice(0, 120);
    const password = String(body.password || '');
    if (password.length < 10 || !/[A-Za-z]/.test(password) || !/[0-9]/.test(password)) {
      return jsonResp(req, 400, { error: 'رمز عبور باید حداقل ۱۰ کاراکتر و شامل حرف انگلیسی و عدد باشد.' });
    }
    const role: Role = body.role === 'owner' ? 'owner' : 'staff';
    const permissions = normalizePermissions(body.permissions, role);
    if (role === 'staff' && !permissions.exams && !permissions.seating && !permissions.schedule) {
      return jsonResp(req, 400, { error: 'حداقل یک بخش مجاز برای کاربر انتخاب کنید.' });
    }

    const { data: createdAuth, error: createErr } = await adminClient.auth.admin.createUser({
      email: idPair.email,
      password,
      email_confirm: true,
      user_metadata: { username: idPair.username, full_name: fullName }
    });
    if (createErr || !createdAuth?.user) {
      const msg = createErr?.message || '';
      if (msg.toLowerCase().includes('already') || msg.toLowerCase().includes('registered')) {
        return jsonResp(req, 409, { error: 'این نام کاربری یا ایمیل قبلاً ثبت شده است.' });
      }
      return jsonResp(req, 400, { error: 'ایجاد حساب در سرور ناموفق بود.' });
    }

    const newUid = createdAuth.user.id;
    const { data: insertedRow, error: insertErr } = await adminClient
      .from('panel_users')
      .insert({
        user_id: newUid,
        username: idPair.username,
        email: idPair.email,
        full_name: fullName,
        role,
        permissions,
        is_active: true
      })
      .select('user_id, username, email, full_name, role, permissions, is_active, created_at')
      .single();

    if (insertErr) {
      // Roll back Auth user so no orphan account remains
      await adminClient.auth.admin.deleteUser(newUid).catch(() => {});
      return jsonResp(req, 500, { error: 'ثبت مشخصات کاربر در جدول panel_users ناموفق بود.' });
    }

    return jsonResp(req, 201, { user: insertedRow });
  }

  if (action === 'toggle') {
    const targetId = String(body.user_id || '').trim();
    if (!targetId) return jsonResp(req, 400, { error: 'شناسه کاربر ارسال نشده است.' });
    if (targetId === callerId) {
      return jsonResp(req, 400, { error: 'امکان غیرفعال کردن حساب کاربری خودتان وجود ندارد.' });
    }
    const isActive = Boolean(body.is_active);
    const { data, error } = await adminClient
      .from('panel_users')
      .update({ is_active: isActive })
      .eq('user_id', targetId)
      .select('user_id, is_active')
      .single();
    if (error || !data) return jsonResp(req, 500, { error: 'به‌روزرسانی وضعیت کاربر ناموفق بود.' });
    return jsonResp(req, 200, { user: data });
  }

  if (action === 'delete') {
    const targetId = String(body.user_id || '').trim();
    if (!targetId) return jsonResp(req, 400, { error: 'شناسه کاربر ارسال نشده است.' });
    if (targetId === callerId) {
      return jsonResp(req, 400, { error: 'امکان حذف حساب کاربری خودتان وجود ندارد.' });
    }
    const { error: delAuthErr } = await adminClient.auth.admin.deleteUser(targetId);
    if (delAuthErr) {
      return jsonResp(req, 500, { error: 'حذف حساب کاربری از سیستم احراز هویت ناموفق بود.' });
    }
    await adminClient.from('panel_users').delete().eq('user_id', targetId);
    return jsonResp(req, 200, { ok: true });
  }

  return jsonResp(req, 400, { error: 'عملیات درخواستی نامعتبر است.' });
});
