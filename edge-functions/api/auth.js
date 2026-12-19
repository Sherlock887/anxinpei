// EdgeOne Makers Edge Function: POST /api/auth
// v16 正式账号安全体系（Supabase Auth + PostgreSQL）
// v16 加固：
//   - 仅信任 EdgeOne 运行时注入的可信 IP（request.eo.clientIp），原子 CAS 窗口限频（读失败 fail-closed）
//   - 修改密码严禁凭 recovery_sent_at 绕过当前密码：仅认 JWT amr 中的 recovery/otp 且签发时间在 15 分钟内；校验旧密码失败计入防爆破锁；改密后注销其他设备会话
//   - initialVault 严格清洗日期键（/^\d{4}-\d{2}-\d{2}$/）与 children / cards ID 白名单

const CORS = {
  'Content-Type': 'application/json; charset=UTF-8',
  'Cache-Control': 'no-store',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin'
};

const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,40}$/;
const DATE_KEY_RE = /^\d{4}-\d{2}-\d{2}$/;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: CORS });
}

function getEnv(ctx, name) {
  if (ctx && ctx.env && ctx.env[name] !== undefined) return ctx.env[name];
  if (typeof globalThis !== 'undefined' && globalThis[name] !== undefined) return globalThis[name];
  return undefined;
}

function getSb(ctx) {
  const url = String(getEnv(ctx, 'SUPABASE_URL') || '').trim().replace(/\/+$/, '');
  const key = String(getEnv(ctx, 'SUPABASE_SERVICE_ROLE_KEY') || '').trim();
  if (!url || !key) return null;
  return { url, key };
}

function sbHeaders(key, extra = {}) {
  return Object.assign({
    'apikey': key,
    'Authorization': `Bearer ${key}`,
    'Content-Type': 'application/json'
  }, extra);
}

function normEmail(raw) {
  return String(raw || '').trim().toLowerCase();
}

function validEmail(e) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e) && e.length <= 120;
}

function normalizeClientIp(raw) {
  let s = String(raw || '').trim();
  if (!s || s.length > 96) return '';
  if (s.includes(',')) s = s.split(',')[0].trim();
  if (s.startsWith('[')) {
    const m = s.match(/^\[([^\]]+)\](?::\d+)?$/);
    if (m) s = m[1];
  } else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(s)) {
    s = s.replace(/:\d+$/, '');
  }
  if (s.includes(':')) {
    const lower = s.toLowerCase();
    const parts = lower.split(':');
    if (parts.length >= 4) return parts.slice(0, 4).join(':') + '::/64';
    return lower;
  }
  return s.length <= 64 ? s : '';
}

function getTrustedClientIp(ctx) {
  const req = ctx && ctx.request;
  const candidates = [
    req && req.eo && req.eo.clientIp,
    ctx && ctx.clientIp,
    req && req.headers && req.headers.get('eo-connecting-ip'),
    req && req.headers && req.headers.get('eo-client-ip')
  ];
  for (const c of candidates) {
    const ip = normalizeClientIp(c);
    if (ip) return ip;
  }
  return 'shared_untrusted';
}

async function sha256Short(text) {
  const buf = new TextEncoder().encode(String(text || ''));
  const hash = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('').slice(0, 32);
}

function decodeJwtPayload(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length < 2) return null;
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 ? '='.repeat(4 - (b64.length % 4)) : '';
    const bin = atob(b64 + pad);
    return JSON.parse(bin);
  } catch (e) {
    return null;
  }
}

async function sbRestGetStatus(sb, path) {
  try {
    const res = await fetch(`${sb.url}/rest/v1/${path}`, {
      method: 'GET',
      headers: sbHeaders(sb.key)
    });
    if (!res.ok) return { ok: false, status: res.status, data: null };
    const data = await res.json().catch(() => null);
    return { ok: true, status: res.status, data };
  } catch (e) {
    return { ok: false, status: 0, data: null };
  }
}

async function sbRestGet(sb, path) {
  const r = await sbRestGetStatus(sb, path);
  return r.ok ? r.data : null;
}

async function sbRestUpsert(sb, table, row) {
  const res = await fetch(`${sb.url}/rest/v1/${table}`, {
    method: 'POST',
    headers: sbHeaders(sb.key, { 'Prefer': 'resolution=merge-duplicates,return=representation' }),
    body: JSON.stringify(row)
  });
  if (!res.ok) return null;
  return res.json().catch(() => null);
}

async function sbRestDelete(sb, path) {
  const res = await fetch(`${sb.url}/rest/v1/${path}`, {
    method: 'DELETE',
    headers: sbHeaders(sb.key, { 'Prefer': 'return=minimal' })
  });
  return res.ok;
}

/* ==================== 原子窗口限频（CAS + fail-closed） ==================== */
const LOCK_MAX = 5;
const LOCK_WINDOW_MS = 10 * 60 * 1000;

async function reserveWindowLimit(sb, key, maxCount, windowMs) {
  for (let attempt = 0; attempt < 5; attempt++) {
    const r = await sbRestGetStatus(sb, `ai_rate_limits?rl_key=eq.${encodeURIComponent(key)}&select=used,updated_at`);
    if (!r.ok || !Array.isArray(r.data)) return { blocked: true, dbError: true, waitMin: 1, used: maxCount, key };
    const nowIso = new Date().toISOString();
    if (!r.data.length) {
      const ins = await fetch(`${sb.url}/rest/v1/ai_rate_limits`, {
        method: 'POST',
        headers: sbHeaders(sb.key, { 'Prefer': 'return=representation' }),
        body: JSON.stringify({ rl_key: key, used: 1, updated_at: nowIso })
      }).catch(() => null);
      if (ins && ins.ok) return { blocked: false, used: 1, key };
      if (ins && ins.status === 409) continue;
      return { blocked: true, dbError: true, waitMin: 1, used: maxCount, key };
    }
    const row = r.data[0];
    const age = Date.now() - (Date.parse(row.updated_at || '') || 0);
    const prevUsed = parseInt(row.used, 10) || 0;
    const nextUsed = age > windowMs ? 1 : prevUsed + 1;
    if (age <= windowMs && prevUsed >= maxCount) {
      const waitMin = Math.max(1, Math.ceil((windowMs - age) / 60000));
      return { blocked: true, used: prevUsed, waitMin, key };
    }
    const patch = await fetch(`${sb.url}/rest/v1/ai_rate_limits?rl_key=eq.${encodeURIComponent(key)}&used=eq.${prevUsed}`, {
      method: 'PATCH',
      headers: sbHeaders(sb.key, { 'Prefer': 'return=representation' }),
      body: JSON.stringify({ used: nextUsed, updated_at: nowIso })
    }).catch(() => null);
    if (!patch || !patch.ok) return { blocked: true, dbError: true, waitMin: 1, used: maxCount, key };
    const upd = await patch.json().catch(() => []);
    if (Array.isArray(upd) && upd.length > 0) return { blocked: false, used: nextUsed, key };
  }
  return { blocked: true, waitMin: 1, used: maxCount, key };
}

async function checkLoginLock(sb, email) {
  const key = 'login_fail:' + await sha256Short(email);
  const r = await sbRestGetStatus(sb, `ai_rate_limits?rl_key=eq.${encodeURIComponent(key)}&select=used,updated_at`);
  if (!r.ok || !Array.isArray(r.data) || !r.data.length) return { locked: false, used: 0, key };
  const row = r.data[0];
  const age = Date.now() - (Date.parse(row.updated_at || '') || 0);
  if (age > LOCK_WINDOW_MS) return { locked: false, used: 0, key };
  const used = parseInt(row.used, 10) || 0;
  if (used >= LOCK_MAX) {
    const waitMin = Math.max(1, Math.ceil((LOCK_WINDOW_MS - age) / 60000));
    return { locked: true, used, waitMin, key };
  }
  return { locked: false, used, key };
}

async function recordLoginFail(sb, key, prevUsed) {
  if (!key) return;
  try {
    await sbRestUpsert(sb, 'ai_rate_limits', {
      rl_key: key,
      used: (prevUsed || 0) + 1,
      updated_at: new Date().toISOString()
    });
  } catch (e) {}
}

async function clearLoginFail(sb, key) {
  if (!key) return;
  try {
    await sbRestDelete(sb, `ai_rate_limits?rl_key=eq.${encodeURIComponent(key)}`);
  } catch (e) {}
}

async function verifyBearerUser(sb, request) {
  const authHeader = request.headers.get('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!token) return null;
  const uRes = await fetch(`${sb.url}/auth/v1/user`, {
    method: 'GET',
    headers: { 'apikey': sb.key, 'Authorization': `Bearer ${token}` }
  });
  if (!uRes.ok) return null;
  const u = await uRes.json().catch(() => null);
  return u && u.id ? { user: u, token } : null;
}

function safeId(raw, prefix) {
  const s = String(raw || '').trim();
  if (SAFE_ID_RE.test(s)) return s;
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}`;
}

function sanitizeEntriesMap(raw) {
  const out = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  for (const k of Object.keys(raw)) {
    if (!DATE_KEY_RE.test(k)) continue;
    const e = raw[k];
    if (!e || typeof e !== 'object' || Array.isArray(e)) continue;
    const cp = Object.assign({}, e);
    if (cp.cardId) cp.cardId = SAFE_ID_RE.test(String(cp.cardId)) ? String(cp.cardId) : '';
    out[k] = cp;
  }
  return out;
}

function sanitizeCardList(cards) {
  if (!Array.isArray(cards)) return [];
  return cards.slice(0, 200).filter(c => c && typeof c === 'object').map((c, idx) => Object.assign({}, c, {
    id: safeId(c.id, `card${idx}`)
  }));
}

function sanitizeChildrenMap(rawChildren) {
  if (!rawChildren || typeof rawChildren !== 'object' || Array.isArray(rawChildren)) return null;
  const out = {};
  for (const k of Object.keys(rawChildren).slice(0, 12)) {
    if (!SAFE_ID_RE.test(k)) continue;
    const c = rawChildren[k];
    if (!c || typeof c !== 'object') continue;
    out[k] = {
      id: k,
      profile: (c.profile && typeof c.profile === 'object') ? c.profile : {},
      entries: sanitizeEntriesMap(c.entries),
      deletedEntries: (c.deletedEntries && typeof c.deletedEntries === 'object') ? c.deletedEntries : {},
      cards: sanitizeCardList(c.cards),
      weeklyAI: (c.weeklyAI && typeof c.weeklyAI === 'object') ? c.weeklyAI : null,
      familyCode: (typeof c.familyCode === 'string' && c.familyCode.length <= 24) ? c.familyCode : ''
    };
  }
  return Object.keys(out).length ? out : null;
}

function sanitizeInitialVault(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const children = sanitizeChildrenMap(raw.children);
  const activeChildId = (typeof raw.activeChildId === 'string' && SAFE_ID_RE.test(raw.activeChildId))
    ? raw.activeChildId
    : (children ? Object.keys(children)[0] : 'c_main');
  const out = {
    profile: (raw.profile && typeof raw.profile === 'object') ? raw.profile : {},
    entries: sanitizeEntriesMap(raw.entries),
    deletedEntries: (raw.deletedEntries && typeof raw.deletedEntries === 'object') ? raw.deletedEntries : {},
    cards: sanitizeCardList(raw.cards),
    phrases: Array.isArray(raw.phrases) ? raw.phrases.slice(0, 200) : [],
    starred: Array.isArray(raw.starred) ? raw.starred.slice(0, 200) : [],
    settings: (raw.settings && typeof raw.settings === 'object') ? raw.settings : { signals: '', code: '' },
    weeklyAI: (raw.weeklyAI && typeof raw.weeklyAI === 'object') ? raw.weeklyAI : null,
    activeChildId,
    children,
    deletedCards: (raw.deletedCards && typeof raw.deletedCards === 'object') ? raw.deletedCards : {},
    deletedPhrases: (raw.deletedPhrases && typeof raw.deletedPhrases === 'object') ? raw.deletedPhrases : {},
    deletedChildren: (raw.deletedChildren && typeof raw.deletedChildren === 'object') ? raw.deletedChildren : {},
    rev: 1,
    updatedAt: new Date().toISOString()
  };
  if (JSON.stringify(out).length > 2 * 1024 * 1024) return null;
  return out;
}

async function loadUserVault(sb, userId) {
  const r = await sbRestGetStatus(sb, `user_vaults?user_id=eq.${encodeURIComponent(userId)}&select=vault,updated_at,display_role`);
  if (!r.ok) return { status: 'error', row: null };
  if (!Array.isArray(r.data) || !r.data.length) return { status: 'empty', row: null };
  return { status: 'ok', row: r.data[0] };
}

function sanitizeBabyCare(bc) {
  if (!bc || typeof bc !== 'object') return undefined;
  const clean = {};
  if (bc.milk) clean.milk = String(bc.milk).slice(0, 80);
  if (bc.solids) clean.solids = String(bc.solids).slice(0, 80);
  if (bc.sleep) clean.sleep = String(bc.sleep).slice(0, 80);
  if (bc.poop) clean.poop = String(bc.poop).slice(0, 80);
  return Object.keys(clean).length ? clean : undefined;
}

async function loadUserFamilies(sb, userId) {
  const rows = await sbRestGet(sb, `family_members?user_id=eq.${encodeURIComponent(userId)}&select=id,family_code,role,token_hash,share_promise,joined_at&order=joined_at.desc&limit=10`);
  if (!Array.isArray(rows) || !rows.length) return [];
  const results = [];
  const seenCodes = new Set();
  for (const mine of rows) {
    if (!mine || !mine.family_code || seenCodes.has(mine.family_code)) continue;
    seenCodes.add(mine.family_code);
    const minePending = String(mine.token_hash || '').startsWith('pending:');
    if (minePending) {
      results.push({
        code: mine.family_code,
        memberId: mine.id,
        role: mine.role,
        sharePromise: !!mine.share_promise,
        pending: true,
        isCreator: false,
        child: {},
        members: [],
        pendingMembers: [],
        others: []
      });
      continue;
    }
    const famRows = await sbRestGet(sb, `families?code=eq.${encodeURIComponent(mine.family_code)}&select=code,child,created_by`);
    const fam = Array.isArray(famRows) && famRows.length ? famRows[0] : { code: mine.family_code, child: {}, created_by: null };
    const allRows = await sbRestGet(sb, `family_members?family_code=eq.${encodeURIComponent(mine.family_code)}&select=id,user_id,role,token_hash,share_promise,entries,cards,joined_at,updated_at&order=joined_at.asc`);
    const list = Array.isArray(allRows) ? allRows : [];
    const approved = list.filter(m => !String(m.token_hash || '').startsWith('pending:'));
    const pendingList = list.filter(m => String(m.token_hash || '').startsWith('pending:'));
    const isCreator = !!(
      (fam.created_by && fam.created_by === userId) ||
      (!fam.created_by && approved.length && approved[0].id === mine.id)
    );
    const members = [];
    const others = [];
    for (const m of approved) {
      members.push({ id: m.id, role: m.role, sharePromise: !!m.share_promise, joinedAt: m.joined_at });
      if (m.id !== mine.id) {
        const cleanEntries = {};
        const src = (m.entries && typeof m.entries === 'object') ? m.entries : {};
        for (const dk of Object.keys(src)) {
          if (!DATE_KEY_RE.test(dk)) continue;
          const e = src[dk];
          if (!e || typeof e !== 'object') continue;
          const item = {
            effort: String(e.effort || ''),
            words: String(e.words || ''),
            note: String(e.note || ''),
            newSit: String(e.newSit || ''),
            tags: Array.isArray(e.tags) ? e.tags : [],
            cardId: (e.cardId && SAFE_ID_RE.test(String(e.cardId))) ? String(e.cardId) : ''
          };
          const bc = sanitizeBabyCare(e.babyCare);
          if (bc) item.babyCare = bc;
          if (m.share_promise) {
            item.promise = e.promise || null;
            item.apologized = !!e.apologized;
          }
          cleanEntries[dk] = item;
        }
        others.push({
          id: m.id,
          role: m.role,
          sharePromise: !!m.share_promise,
          updatedAt: m.updated_at ? Date.parse(m.updated_at) || 0 : 0,
          entries: cleanEntries,
          cards: Array.isArray(m.cards) ? m.cards.filter(c => c && c.id && SAFE_ID_RE.test(String(c.id))) : []
        });
      }
    }
    const pendingMembers = isCreator
      ? pendingList.map(m => ({ id: m.id, role: m.role, joinedAt: m.joined_at ? Date.parse(m.joined_at) || 0 : 0 }))
      : [];
    results.push({
      code: mine.family_code,
      memberId: mine.id,
      pending: false,
      isCreator,
      pendingMembers,
      role: mine.role,
      sharePromise: !!mine.share_promise,
      child: fam.child || {},
      childId: (fam.child && typeof fam.child.childId === 'string' && SAFE_ID_RE.test(fam.child.childId)) ? fam.child.childId : '',
      members,
      others
    });
  }
  return results;
}
async function loadUserFamilySummary(sb, userId) {
  const list = await loadUserFamilies(sb, userId);
  return list.length ? list[0] : null;
}

async function signInPassword(sb, email, password) {
  const res = await fetch(`${sb.url}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: {
      'apikey': sb.key,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ email, password })
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

// 严格校验 recovery JWT：只认 JWT amr 含 recovery/otp 且签发在 15 分钟内，绝不靠公开可触发的 recovery_sent_at 绕过！
function hasStrictRecoveryProof(token) {
  const payload = decodeJwtPayload(token);
  if (!payload || !Array.isArray(payload.amr)) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  const rec = payload.amr.find(a => a && (a.method === 'recovery' || a.method === 'otp'));
  if (!rec) return false;
  const ts = typeof rec.timestamp === 'number' ? rec.timestamp : (typeof payload.iat === 'number' ? payload.iat : null);
  if (ts !== null && (nowSec - ts > 15 * 60 || ts - nowSec > 300)) return false;
  return true;
}

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS });
}

export async function onRequestPost(context) {
  try {
    const sb = getSb(context);
    if (!sb) {
      return json({ ok: false, code: 'NO_CLOUD', error: '云端账号服务还没配置好' }, 503);
    }

    const body = await context.request.json().catch(() => null);
    if (!body || !body.action) {
      return json({ ok: false, error: '缺少操作类型' }, 400);
    }

    const action = body.action;
    const ipHash = await sha256Short('ip:' + getTrustedClientIp(context));

    // 1. 注册新账号（8～72 位密码 + 原子 IP 限频）
    if (action === 'register') {
      const regRl = await reserveWindowLimit(sb, 'reg_ip:' + ipHash, 5, 60 * 60 * 1000);
      if (regRl.blocked) {
        return json({ ok: false, code: 'RATE_LIMIT', error: `当前网络注册请求过于频繁，请 ${regRl.waitMin} 分钟后再试` }, 429);
      }

      const email = normEmail(body.email);
      const password = String(body.password || '');
      const role = String(body.role || '爸爸').trim().slice(0, 16) || '爸爸';

      if (!validEmail(email)) {
        return json({ ok: false, error: '请输入正确的邮箱地址' }, 400);
      }
      if (password.length < 8 || password.length > 72) {
        return json({ ok: false, error: '为了账号安全，密码请设为 8～72 位（字母或数字均可）' }, 400);
      }

      const origin = new URL(context.request.url).origin;
      const redirectTo = `${origin}/`;
      const signupRes = await fetch(`${sb.url}/auth/v1/signup?redirect_to=${encodeURIComponent(redirectTo)}`, {
        method: 'POST',
        headers: {
          'apikey': sb.key,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          email,
          password,
          data: { role }
        })
      });
      const signed = await signupRes.json().catch(() => ({}));
      if (!signupRes.ok) {
        const msg = String(signed.msg || signed.message || signed.error_description || '');
        if (signupRes.status === 429 || /rate limit|too many/i.test(msg)) {
          return json({ ok: false, code: 'RATE_LIMIT', error: '验证邮件发送太频繁了，请稍等几分钟再试' }, 429);
        }
        return json({ ok: false, error: '注册失败，请检查邮箱与密码后稍后再试' }, 400);
      }

      // 若开启邮箱验证，Supabase signup 不会立刻签发 access_token（且重复邮箱也返回同样中性提示，防邮箱枚举）
      if (!signed.access_token) {
        return json({
          ok: true,
          needsEmailConfirm: true,
          email,
          message: '数字验证码已发往你的邮箱，请查看收件箱（或垃圾箱）并输入验证码完成注册。'
        });
      }

      const uid = signed.user && signed.user.id;
      const providedVault = !!(body.initialVault && typeof body.initialVault === 'object');
      const cleanVault = sanitizeInitialVault(body.initialVault);
      let vaultStatus = providedVault && !cleanVault ? 'too_large' : 'empty';
      let finalRev = 0;
      if (uid && cleanVault) {
        const upOk = await sbRestUpsert(sb, 'user_vaults', {
          user_id: uid,
          email,
          display_role: role,
          vault: cleanVault,
          updated_at: cleanVault.updatedAt
        });
        vaultStatus = upOk ? 'ok' : 'error';
        finalRev = upOk ? cleanVault.rev : 0;
      }

      return json({
        ok: true,
        needsEmailConfirm: false,
        user: { id: uid, email },
        accessToken: signed.access_token,
        refreshToken: signed.refresh_token,
        expiresAt: Date.now() + ((signed.expires_in || 3600) * 1000),
        vault: vaultStatus === 'ok' ? cleanVault : null,
        vaultStatus,
        rev: finalRev,
        family: null,
        families: []
      });
    }

    // 1b. 校验注册 6 位邮箱验证码（OTP）并自动完成登录与首次云端同步
    if (action === 'verify_signup_otp') {
      const email = normEmail(body.email);
      const token = String(body.token || '').replace(/\s+/g, '');
      const role = String(body.role || '爸爸').trim().slice(0, 16) || '爸爸';
      if (!validEmail(email)) {
        return json({ ok: false, error: '邮箱格式不正确' }, 400);
      }
      if (!/^\d{6,8}$/.test(token)) {
        return json({ ok: false, error: '请输入邮件里完整的数字验证码' }, 400);
      }

      const otpRl = await reserveWindowLimit(sb, 'otp_try:' + await sha256Short(email), 8, 10 * 60 * 1000);
      if (otpRl.blocked) {
        return json({ ok: false, code: 'RATE_LIMIT', error: `验证码尝试次数过多，请 ${otpRl.waitMin} 分钟后再试或重新发送` }, 429);
      }

      const vRes = await fetch(`${sb.url}/auth/v1/verify`, {
        method: 'POST',
        headers: {
          'apikey': sb.key,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ type: 'signup', email, token })
      });
      const verified = await vRes.json().catch(() => ({}));
      if (!vRes.ok || !verified.access_token) {
        return json({ ok: false, code: 'INVALID_OTP', error: '验证码不正确或已过期，请核对或点「重新发送」' }, 400);
      }

      const uid = verified.user && verified.user.id;
      const providedVault = !!(body.initialVault && typeof body.initialVault === 'object');
      const cleanVault = sanitizeInitialVault(body.initialVault);
      let vaultStatus = providedVault && !cleanVault ? 'too_large' : 'empty';
      let finalRev = 0;
      if (uid && cleanVault) {
        const upOk = await sbRestUpsert(sb, 'user_vaults', {
          user_id: uid,
          email,
          display_role: role,
          vault: cleanVault,
          updated_at: cleanVault.updatedAt
        });
        vaultStatus = upOk ? 'ok' : 'error';
        finalRev = upOk ? cleanVault.rev : 0;
      }

      return json({
        ok: true,
        user: { id: uid, email: (verified.user && verified.user.email) || email },
        accessToken: verified.access_token,
        refreshToken: verified.refresh_token,
        expiresAt: Date.now() + ((verified.expires_in || 3600) * 1000),
        vault: vaultStatus === 'ok' ? cleanVault : null,
        vaultStatus,
        rev: finalRev,
        family: null,
        families: []
      });
    }

    // 1c. 重新发送注册 6 位邮箱验证码（带频率限制）
    if (action === 'resend_signup_otp') {
      const email = normEmail(body.email);
      if (!validEmail(email)) {
        return json({ ok: false, error: '请输入正确的邮箱地址' }, 400);
      }
      const rsRl = await reserveWindowLimit(sb, 'otp_resend:' + ipHash, 5, 10 * 60 * 1000);
      if (rsRl.blocked) {
        return json({ ok: false, code: 'RATE_LIMIT', error: `发送太频繁了，请 ${rsRl.waitMin} 分钟后再试` }, 429);
      }
      const res = await fetch(`${sb.url}/auth/v1/resend`, {
        method: 'POST',
        headers: {
          'apikey': sb.key,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ type: 'signup', email })
      });
      if (res.status === 429) {
        return json({ ok: false, code: 'RATE_LIMIT', error: '发送太频繁了，请稍等 1 分钟后再试' }, 429);
      }
      if (!res.ok) {
        return json({ ok: false, error: '重发验证码失败，请稍后再试' }, 502);
      }
      return json({ ok: true, message: '新的数字验证码已发往你的邮箱，请查收（留意垃圾箱）' });
    }

    // 2. 邮箱密码登录（邮箱 10 分钟 5 次锁 + 原子 IP 防撞库限频）
    if (action === 'login') {
      const email = normEmail(body.email);
      const password = String(body.password || '');
      if (!validEmail(email) || !password) {
        return json({ ok: false, error: '请输入邮箱和密码' }, 400);
      }

      const lock = await checkLoginLock(sb, email);
      if (lock.locked) {
        return json({
          ok: false,
          code: 'LOGIN_LOCKED',
          error: `密码连续输错次数过多，为保护账号安全，请 ${lock.waitMin} 分钟后再试（或点「忘记密码」重置）`
        }, 429);
      }

      const login = await signInPassword(sb, email, password);
      if (!login.ok || !login.data.access_token) {
        const errMsg = String((login.data && (login.data.error_description || login.data.msg || login.data.error_code)) || '');
        if (/email.?not.?confirmed/i.test(errMsg)) {
          return json({
            ok: false,
            code: 'EMAIL_NOT_CONFIRMED',
            error: '该邮箱尚未完成验证，请输入邮件里的数字验证码（或点「重新发送」）'
          }, 403);
        }
        await recordLoginFail(sb, lock.key, lock.used);
        const ipRl = await reserveWindowLimit(sb, 'login_ip:' + ipHash, 20, LOCK_WINDOW_MS);
        if (ipRl.blocked) {
          return json({ ok: false, code: 'LOGIN_LOCKED', error: `当前网络尝试次数过多，请 ${ipRl.waitMin} 分钟后再试` }, 429);
        }
        const left = Math.max(0, LOCK_MAX - (lock.used + 1));
        const hint = left > 0 ? `（还可再试 ${left} 次）` : '（已临时锁定 10 分钟）';
        return json({ ok: false, code: 'BAD_CREDENTIALS', error: `邮箱或密码不正确${hint}` }, 401);
      }

      if (lock.used > 0) await clearLoginFail(sb, lock.key);

      const uid = login.data.user && login.data.user.id;
      const [vaultRes, families] = await Promise.all([
        loadUserVault(sb, uid),
        loadUserFamilies(sb, uid)
      ]);
      const vaultRow = vaultRes.row;
      const rev = (vaultRow && vaultRow.vault && Number.isInteger(vaultRow.vault.rev)) ? vaultRow.vault.rev : (vaultRow && vaultRow.vault ? 1 : 0);

      return json({
        ok: true,
        user: { id: uid, email: login.data.user.email || email },
        accessToken: login.data.access_token,
        refreshToken: login.data.refresh_token,
        expiresAt: Date.now() + ((login.data.expires_in || 3600) * 1000),
        vault: vaultRow ? vaultRow.vault : null,
        vaultStatus: vaultRes.status,
        rev,
        vaultUpdatedAt: vaultRow ? vaultRow.updated_at : null,
        family: families.length ? families[0] : null,
        families
      });
    }

    // 3. 忘记密码：发送重置邮件（原子 IP 限频）
    if (action === 'forgot_password') {
      const fpRl = await reserveWindowLimit(sb, 'forgot_ip:' + ipHash, 5, 60 * 60 * 1000);
      if (fpRl.blocked) {
        return json({ ok: false, error: `重置邮件发送太频繁了，请 ${fpRl.waitMin} 分钟后再试` }, 429);
      }
      const email = normEmail(body.email);
      if (!validEmail(email)) {
        return json({ ok: false, error: '请输入正确的注册邮箱地址' }, 400);
      }

      const origin = new URL(context.request.url).origin;
      const redirectTo = `${origin}/`;
      const res = await fetch(`${sb.url}/auth/v1/recover?redirect_to=${encodeURIComponent(redirectTo)}`, {
        method: 'POST',
        headers: {
          'apikey': sb.key,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ email })
      });
      if (res.status === 429) {
        return json({ ok: false, error: '重置邮件发送太频繁了，请稍等几分钟再试' }, 429);
      }
      if (!res.ok) {
        return json({ ok: false, error: '发送重置邮件失败，请稍后再试' }, 502);
      }
      return json({ ok: true, message: '如果该邮箱已注册，重置密码链接已发往你的邮箱（请留意垃圾箱），点开即可重设密码。' });
    }

    // 4. 无感刷新登录态
    if (action === 'refresh') {
      const refreshToken = String(body.refreshToken || '').trim();
      if (!refreshToken) return json({ ok: false, error: '缺少刷新凭证' }, 400);
      const res = await fetch(`${sb.url}/auth/v1/token?grant_type=refresh_token`, {
        method: 'POST',
        headers: {
          'apikey': sb.key,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ refresh_token: refreshToken })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.access_token) {
        return json({ ok: false, code: 'SESSION_EXPIRED', error: '登录已过期，请重新登录' }, 401);
      }
      return json({
        ok: true,
        user: { id: data.user && data.user.id, email: data.user && data.user.email },
        accessToken: data.access_token,
        refreshToken: data.refresh_token || refreshToken,
        expiresAt: Date.now() + ((data.expires_in || 3600) * 1000)
      });
    }

    // 4b. 退出登录：服务端主动吊销 refresh token（scope=global，确保旧 refresh token 立即失效）
    if (action === 'logout') {
      const verified = await verifyBearerUser(sb, context.request);
      if (!verified) {
        return json({ ok: true, revoked: false });
      }
      const { user: u, token } = verified;
      let revoked = false;
      try {
        const r1 = await fetch(`${sb.url}/auth/v1/logout?scope=global`, {
          method: 'POST',
          headers: { 'apikey': sb.key, 'Authorization': `Bearer ${token}` }
        });
        if (r1.ok || r1.status === 204) revoked = true;
      } catch (e) {}
      if (!revoked && u && u.id) {
        try {
          const r2 = await fetch(`${sb.url}/auth/v1/admin/users/${encodeURIComponent(u.id)}/logout`, {
            method: 'POST',
            headers: sbHeaders(sb.key),
            body: JSON.stringify({ scope: 'global' })
          });
          if (r2.ok || r2.status === 204) revoked = true;
        } catch (e) {}
      }
      return json({ ok: true, revoked });
    }

    // 5. 修改密码（严格验证当前密码 + 防爆破计数；邮箱找回只认 JWT amr=recovery/otp 且 <=15 分钟；改密后注销其他会话）
    if (action === 'change_password') {
      const verified = await verifyBearerUser(sb, context.request);
      if (!verified) return json({ ok: false, code: 'SESSION_EXPIRED', error: '链接或登录已过期，请重新操作' }, 401);
      const { user: u, token } = verified;
      const newPassword = String(body.newPassword || '');
      if (newPassword.length < 8 || newPassword.length > 72) {
        return json({ ok: false, error: '新密码请设为 8～72 位（字母或数字均可）' }, 400);
      }

      const isRecoveryFlow = body.isRecovery === true;
      if (isRecoveryFlow) {
        if (!hasStrictRecoveryProof(token)) {
          return json({ ok: false, code: 'CURRENT_PASSWORD_REQUIRED', error: '为了保护账号安全，修改密码需输入当前密码（或通过 15 分钟内有效的邮箱重置链接操作）' }, 403);
        }
      } else {
        const currentPassword = String(body.currentPassword || '');
        if (!currentPassword) {
          return json({ ok: false, code: 'CURRENT_PASSWORD_REQUIRED', error: '请输入当前密码以验证身份' }, 400);
        }
        if (!u.email) {
          return json({ ok: false, error: '无法验证当前账号邮箱' }, 400);
        }
        const emailNorm = normEmail(u.email);
        const lock = await checkLoginLock(sb, emailNorm);
        if (lock.locked) {
          return json({ ok: false, code: 'LOGIN_LOCKED', error: `密码连续输错过多，请 ${lock.waitMin} 分钟后再试` }, 429);
        }
        const check = await signInPassword(sb, emailNorm, currentPassword);
        if (!check.ok) {
          await recordLoginFail(sb, lock.key, lock.used);
          return json({ ok: false, code: 'BAD_CURRENT_PASSWORD', error: '当前密码不正确，请重试' }, 401);
        }
        if (lock.used > 0) await clearLoginFail(sb, lock.key);
      }

      const upd = await fetch(`${sb.url}/auth/v1/admin/users/${encodeURIComponent(u.id)}`, {
        method: 'PUT',
        headers: sbHeaders(sb.key),
        body: JSON.stringify({ password: newPassword })
      });
      if (!upd.ok) return json({ ok: false, error: '修改密码失败，请稍后再试' }, 500);

      // 改密后主动使其他已登录设备会话失效（best-effort，并签发当前新会话）
      try {
        await fetch(`${sb.url}/auth/v1/logout?scope=others`, {
          method: 'POST',
          headers: { 'apikey': sb.key, 'Authorization': `Bearer ${token}` }
        });
      } catch (e) {}

      if (u.email) {
        const lk = 'login_fail:' + await sha256Short(normEmail(u.email));
        await clearLoginFail(sb, lk);
      }
      return json({ ok: true, email: u.email || '' });
    }

    // 6. 注销账号并彻底删除云端全部数据（含孤立 families 清理）
    if (action === 'delete_account') {
      const verified = await verifyBearerUser(sb, context.request);
      if (!verified || !verified.user.email) return json({ ok: false, code: 'SESSION_EXPIRED', error: '登录已过期，请重新登录' }, 401);
      const u = verified.user;
      const password = String(body.password || '');
      if (!password) return json({ ok: false, error: '请输入当前密码以确认注销' }, 400);

      const emailNorm = normEmail(u.email);
      const lock = await checkLoginLock(sb, emailNorm);
      if (lock.locked) {
        return json({ ok: false, code: 'LOGIN_LOCKED', error: `密码连续输错过多，请 ${lock.waitMin} 分钟后再试` }, 429);
      }
      const check = await signInPassword(sb, emailNorm, password);
      if (!check.ok) {
        await recordLoginFail(sb, lock.key, lock.used);
        return json({ ok: false, error: '当前密码不正确，已取消注销' }, 401);
      }

      const myFams = await sbRestGet(sb, `family_members?user_id=eq.${encodeURIComponent(u.id)}&select=family_code`);
      const famCodes = Array.isArray(myFams) ? [...new Set(myFams.map(r => r && r.family_code).filter(Boolean))] : [];

      const delFamOk = await sbRestDelete(sb, `family_members?user_id=eq.${encodeURIComponent(u.id)}`);
      if (!delFamOk) {
        return json({ ok: false, error: '清理家庭互通记录失败，账号尚未注销，请稍后重试' }, 503);
      }
      for (const code of famCodes) {
        const left = await sbRestGet(sb, `family_members?family_code=eq.${encodeURIComponent(code)}&select=id,token_hash`);
        const hasApproved = Array.isArray(left) && left.some(r => r && !String(r.token_hash || '').startsWith('pending:'));
        if (Array.isArray(left) && !hasApproved) {
          if (left.length > 0) {
            await sbRestDelete(sb, `family_members?family_code=eq.${encodeURIComponent(code)}`);
          }
          await sbRestDelete(sb, `families?code=eq.${encodeURIComponent(code)}`);
        }
      }

      const delVaultOk = await sbRestDelete(sb, `user_vaults?user_id=eq.${encodeURIComponent(u.id)}`);
      if (!delVaultOk) {
        return json({ ok: false, error: '清理云端保险箱失败，账号尚未注销，请稍后重试' }, 503);
      }
      const delRes = await fetch(`${sb.url}/auth/v1/admin/users/${encodeURIComponent(u.id)}`, {
        method: 'DELETE',
        headers: sbHeaders(sb.key)
      });
      if (!delRes.ok) {
        return json({ ok: false, error: '注销登录身份失败，请重试以完成注销' }, 500);
      }
      const lk = 'login_fail:' + await sha256Short(emailNorm);
      await clearLoginFail(sb, lk);
      return json({ ok: true });
    }

    return json({ ok: false, error: '不支持的操作' }, 400);
  } catch (err) {
    return json({ ok: false, error: '账号服务暂时开小差了，请稍后再试' }, 500);
  }
}
