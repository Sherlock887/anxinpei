// EdgeOne Makers Edge Function: POST /api/family
// v16 父母互通（家庭同步）：各自写、互相看、后端强制隔离，绝对不能修改对方的记录。
// v16 加固：
//   - join 仅信任 EdgeOne 运行时可信 IP（request.eo.clientIp）+ 原子 CAS 限频（读失败 fail-closed）
//   - families.child 保留绑定的 childId，防止多孩家庭在新设备登录后误挂到另一个孩子
//   - cardId / memberId / entries 日期键严格白名单清洗；保留 babyCare；支持服务端 leave

const CORS = {
  'Content-Type': 'application/json; charset=UTF-8',
  'Cache-Control': 'no-store',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin'
};

const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,40}$/;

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

function isPendingMember(m) {
  return String((m && m.token_hash) || '').startsWith('pending:');
}

function rawTokenHash(m) {
  return String((m && m.token_hash) || '').replace(/^pending:/, '');
}

async function verifyJwtUser(sb, request) {
  const authHeader = request.headers.get('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!token) return null;
  const res = await fetch(`${sb.url}/auth/v1/user`, {
    method: 'GET',
    headers: { 'apikey': sb.key, 'Authorization': `Bearer ${token}` }
  });
  if (!res.ok) return null;
  const u = await res.json().catch(() => null);
  return u && u.id ? u : null;
}

function getKV(ctx) {
  const kv = getEnv(ctx, 'PEIBAN_KV');
  if (kv && typeof kv.get === 'function' && typeof kv.put === 'function') return kv;
  return null;
}

const CODE_CHARS = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
function randomChars(len) {
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  let out = '';
  for (let i = 0; i < len; i++) out += CODE_CHARS[arr[i] % CODE_CHARS.length];
  return out;
}
function randomHex(bytes) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
}
function genFamilyCode() {
  return `AXP-${randomChars(4)}-${randomChars(4)}`;
}
function normCode(raw) {
  const s = String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (s.length === 11 && s.startsWith('AXP')) return `${s.slice(0, 3)}-${s.slice(3, 7)}-${s.slice(7, 11)}`;
  if (s.length === 8) return `AXP-${s.slice(0, 4)}-${s.slice(4, 8)}`;
  return String(raw || '').trim().toUpperCase();
}
async function sha256(text) {
  const buf = new TextEncoder().encode(String(text || ''));
  const hash = await crypto.subtle.digest('SHA-256', buf);
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}

function safeId(raw, prefix) {
  const s = String(raw || '').trim();
  if (SAFE_ID_RE.test(s)) return s;
  return `${prefix}_${randomHex(4)}`;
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

function sanitizeEntries(entries, sharePromise) {
  const out = {};
  if (!entries || typeof entries !== 'object') return out;
  for (const k of Object.keys(entries)) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(k)) continue;
    const e = entries[k];
    if (!e || typeof e !== 'object') continue;
    const rawCardId = e.cardId ? String(e.cardId).trim() : '';
    const clean = {
      effort: String(e.effort || '').slice(0, 1000),
      words: String(e.words || '').slice(0, 500),
      note: String(e.note || '').slice(0, 2000),
      newSit: String(e.newSit || '').slice(0, 1000),
      tags: Array.isArray(e.tags) ? e.tags.slice(0, 12).map(t => String(t).slice(0, 20)) : [],
      cardId: SAFE_ID_RE.test(rawCardId) ? rawCardId : ''
    };
    const bc = sanitizeBabyCare(e.babyCare);
    if (bc) clean.babyCare = bc;
    if (sharePromise) {
      clean.promise = ['kept', 'close', 'slip'].includes(e.promise) ? e.promise : null;
      clean.apologized = !!e.apologized;
    }
    const empty = !clean.effort && !clean.words && !clean.note && !clean.newSit && !clean.tags.length && !clean.promise && !clean.babyCare;
    if (!empty) out[k] = clean;
  }
  return out;
}

function sanitizeCards(cards) {
  if (!Array.isArray(cards)) return [];
  return cards.slice(0, 100).filter(c => c && c.id && c.title).map(c => ({
    id: safeId(c.id, 'card'),
    title: String(c.title).slice(0, 80),
    what: String(c.what || '').slice(0, 1000),
    reasons: Array.isArray(c.reasons) ? c.reasons.slice(0, 12).map(r => String(r).slice(0, 24)) : [],
    worked: String(c.worked || '').slice(0, 1000),
    notWorked: String(c.notWorked || '').slice(0, 1000),
    say: String(c.say || '').slice(0, 1000),
    created: String(c.created || '').slice(0, 16),
    updated: String(c.updated || '').slice(0, 16)
  }));
}

function sanitizeChild(child) {
  const c = child && typeof child === 'object' ? child : {};
  const out = {
    name: String(c.name || '').slice(0, 20),
    pronoun: (c.pronoun === '他' || c.pronoun === '她' || c.pronoun === 'TA') ? c.pronoun : '她',
    age: String(c.age || '').slice(0, 12),
    hobby: String(c.hobby || '').slice(0, 30),
    motto: String(c.motto || '').slice(0, 300)
  };
  if (c.childId && SAFE_ID_RE.test(String(c.childId))) out.childId = String(c.childId);
  return out;
}

/* ==================== Supabase PostgreSQL 后端 ==================== */
async function sbGetStatus(sb, path) {
  try {
    const res = await fetch(`${sb.url}/rest/v1/${path}`, { method: 'GET', headers: sbHeaders(sb.key) });
    if (!res.ok) return { ok: false, data: null };
    return { ok: true, data: await res.json().catch(() => null) };
  } catch (e) {
    return { ok: false, data: null };
  }
}

async function sbGet(sb, path) {
  const r = await sbGetStatus(sb, path);
  return r.ok ? r.data : null;
}

async function sbInsert(sb, table, row) {
  const res = await fetch(`${sb.url}/rest/v1/${table}`, {
    method: 'POST',
    headers: sbHeaders(sb.key, { 'Prefer': 'return=representation' }),
    body: JSON.stringify(row)
  });
  return res.ok;
}

async function sbPatch(sb, path, patch) {
  const res = await fetch(`${sb.url}/rest/v1/${path}`, {
    method: 'PATCH',
    headers: sbHeaders(sb.key, { 'Prefer': 'return=minimal' }),
    body: JSON.stringify(patch)
  });
  return res.ok;
}

async function sbDelete(sb, path) {
  const res = await fetch(`${sb.url}/rest/v1/${path}`, {
    method: 'DELETE',
    headers: sbHeaders(sb.key, { 'Prefer': 'return=minimal' })
  });
  return res.ok;
}

// 原子 CAS 限频（防暴力试码，读失败 fail-closed）
async function checkJoinRateLimit(sb, ctx) {
  const ipHash = (await sha256('join:' + getTrustedClientIp(ctx))).slice(0, 24);
  const key = 'fam_join:' + ipHash;
  const windowMs = 10 * 60 * 1000;
  for (let attempt = 0; attempt < 5; attempt++) {
    const r = await sbGetStatus(sb, `ai_rate_limits?rl_key=eq.${encodeURIComponent(key)}&select=used,updated_at`);
    if (!r.ok || !Array.isArray(r.data)) return { blocked: true };
    const nowIso = new Date().toISOString();
    if (!r.data.length) {
      const ins = await fetch(`${sb.url}/rest/v1/ai_rate_limits`, {
        method: 'POST',
        headers: sbHeaders(sb.key, { 'Prefer': 'return=representation' }),
        body: JSON.stringify({ rl_key: key, used: 1, updated_at: nowIso })
      }).catch(() => null);
      if (ins && ins.ok) return { blocked: false };
      if (ins && ins.status === 409) continue;
      return { blocked: true };
    }
    const row = r.data[0];
    const age = Date.now() - (Date.parse(row.updated_at || '') || 0);
    const prevUsed = parseInt(row.used, 10) || 0;
    if (age <= windowMs && prevUsed >= 12) return { blocked: true };
    const nextUsed = age > windowMs ? 1 : prevUsed + 1;
    const patch = await fetch(`${sb.url}/rest/v1/ai_rate_limits?rl_key=eq.${encodeURIComponent(key)}&used=eq.${prevUsed}`, {
      method: 'PATCH',
      headers: sbHeaders(sb.key, { 'Prefer': 'return=representation' }),
      body: JSON.stringify({ used: nextUsed, updated_at: nowIso })
    }).catch(() => null);
    if (!patch || !patch.ok) return { blocked: true };
    const upd = await patch.json().catch(() => []);
    if (Array.isArray(upd) && upd.length > 0) return { blocked: false };
  }
  return { blocked: true };
}

async function sbLoadFamilyBundle(sb, code, myId) {
  const famRows = await sbGet(sb, `families?code=eq.${encodeURIComponent(code)}&select=code,child,created_by`);
  if (!Array.isArray(famRows) || !famRows.length) return null;
  const fam = famRows[0];
  const memRows = await sbGet(sb, `family_members?family_code=eq.${encodeURIComponent(code)}&select=id,user_id,role,token_hash,share_promise,entries,cards,joined_at,updated_at&order=joined_at.asc`);
  const list = Array.isArray(memRows) ? memRows : [];
  const approved = list.filter(m => !isPendingMember(m));
  const pendingList = list.filter(m => isPendingMember(m));
  const members = approved.map(m => ({
    id: m.id,
    role: m.role,
    sharePromise: !!m.share_promise,
    joinedAt: m.joined_at ? Date.parse(m.joined_at) || 0 : 0
  }));
  const pendingMembers = pendingList.map(m => ({
    id: m.id,
    role: m.role,
    joinedAt: m.joined_at ? Date.parse(m.joined_at) || 0 : 0
  }));
  const others = [];
  for (const m of approved) {
    if (m.id === myId) continue;
    others.push({
      id: m.id,
      role: m.role,
      sharePromise: !!m.share_promise,
      updatedAt: m.updated_at ? Date.parse(m.updated_at) || 0 : 0,
      entries: sanitizeEntries(m.entries, !!m.share_promise),
      cards: sanitizeCards(m.cards)
    });
  }
  return { fam, list, approved, pendingList, members, pendingMembers, others };
}

function isCreatorMember(bundle, mem, userId) {
  if (!bundle || !mem || isPendingMember(mem)) return false;
  if (bundle.fam && bundle.fam.created_by) {
    return !!(userId && bundle.fam.created_by === userId);
  }
  return !!(bundle.approved && bundle.approved.length && bundle.approved[0].id === mem.id);
}

async function handleSupabase(sb, ctx, body) {
  const request = ctx.request;
  const action = body.action;
  const authUser = await verifyJwtUser(sb, request);
  const userId = authUser ? authUser.id : null;

  if (action === 'create') {
    let code = genFamilyCode();
    for (let i = 0; i < 4; i++) {
      const exists = await sbGet(sb, `families?code=eq.${encodeURIComponent(code)}&select=code`);
      if (!Array.isArray(exists) || !exists.length) break;
      code = genFamilyCode();
    }
    const memberId = 'm_' + randomHex(6);
    const token = randomHex(18);
    const tokenHash = await sha256(token);
    const role = String(body.role || '爸爸').trim().slice(0, 16) || '爸爸';
    const sharePromise = !!body.sharePromise;
    const nowIso = new Date().toISOString();
    const child = sanitizeChild(body.child);

    const okFam = await sbInsert(sb, 'families', {
      code,
      child,
      created_by: userId,
      created_at: nowIso
    });
    if (!okFam) return json({ ok: false, error: '创建家庭失败，请稍后重试' }, 502);

    const okMem = await sbInsert(sb, 'family_members', {
      id: memberId,
      family_code: code,
      user_id: userId,
      role,
      token_hash: tokenHash,
      share_promise: sharePromise,
      entries: sanitizeEntries(body.entries, sharePromise),
      cards: sanitizeCards(body.cards),
      joined_at: nowIso,
      updated_at: nowIso
    });
    if (!okMem) return json({ ok: false, error: '初始化成员失败，请稍后重试' }, 502);

    return json({
      ok: true,
      code,
      memberId,
      token,
      role,
      sharePromise,
      isCreator: true,
      pending: false,
      child,
      members: [{ id: memberId, role, sharePromise, joinedAt: Date.now() }],
      pendingMembers: [],
      others: []
    });
  }

  if (action === 'join') {
    if (!userId) {
      return json({ ok: false, code: 'LOGIN_REQUIRED', error: '加入家庭前请先登录账号' }, 401);
    }
    const rl = await checkJoinRateLimit(sb, ctx);
    if (rl.blocked) {
      return json({ ok: false, code: 'RATE_LIMIT', error: '尝试家庭码次数过多，请 10 分钟后再试' }, 429);
    }
    const code = normCode(body.code);
    if (!code) return json({ ok: false, error: '请先输入家庭码' }, 400);
    const bundle = await sbLoadFamilyBundle(sb, code, '');
    if (!bundle) return json({ ok: false, error: '没找到这个家庭码，请检查有没有输错' }, 404);

    const existing = bundle.list.find(m => m.user_id === userId);
    if (existing) {
      if (isPendingMember(existing)) {
        return json({
          ok: true,
          pending: true,
          code,
          memberId: existing.id,
          token: '',
          role: existing.role,
          sharePromise: !!existing.share_promise,
          isCreator: false,
          members: [],
          pendingMembers: [],
          others: [],
          message: '你的加入申请正在等待家庭创建者确认通过'
        });
      }
      const b2 = await sbLoadFamilyBundle(sb, code, existing.id);
      const creator = isCreatorMember(b2, existing, userId);
      return json({
        ok: true,
        pending: false,
        code,
        memberId: existing.id,
        token: '',
        role: existing.role,
        sharePromise: !!existing.share_promise,
        isCreator: creator,
        child: b2.fam.child || {},
        members: b2.members,
        pendingMembers: creator ? b2.pendingMembers : [],
        others: b2.others
      });
    }

    if (bundle.approved.length >= 4) {
      return json({ ok: false, error: '这个家庭成员人数已满（最多 4 位）' }, 400);
    }
    if (bundle.pendingList.length >= 6) {
      return json({ ok: false, error: '当前待确认申请较多，请联系家庭创建者先处理' }, 400);
    }

    const memberId = 'm_' + randomHex(6);
    const token = randomHex(18);
    const tokenHash = await sha256(token);
    const role = String(body.role || '妈妈').trim().slice(0, 16) || '妈妈';
    const sharePromise = !!body.sharePromise;
    const nowIso = new Date().toISOString();

    const okMem = await sbInsert(sb, 'family_members', {
      id: memberId,
      family_code: code,
      user_id: userId,
      role,
      token_hash: 'pending:' + tokenHash,
      share_promise: sharePromise,
      entries: sanitizeEntries(body.entries, sharePromise),
      cards: sanitizeCards(body.cards),
      joined_at: nowIso,
      updated_at: nowIso
    });
    if (!okMem) return json({ ok: false, error: '提交加入申请失败，请稍后重试' }, 502);

    return json({
      ok: true,
      pending: true,
      code,
      memberId,
      token,
      role,
      sharePromise,
      isCreator: false,
      members: [],
      pendingMembers: [],
      others: [],
      message: '已发送加入申请，请等待家庭创建者确认通过后开始互通'
    });
  }

  const code = normCode(body.code);
  const bundle = code ? await sbLoadFamilyBundle(sb, code, '') : null;
  if (!bundle) return json({ ok: false, error: '家庭不存在或已失效' }, 404);

  const mem = bundle.list.find(m => m.id === body.memberId);
  if (!mem) {
    return json({ ok: false, error: '身份校验失败，只能操作自己名下的记录' }, 403);
  }
  let authorized = false;
  if (userId && mem.user_id && mem.user_id === userId) {
    authorized = true;
  } else if (body.token) {
    const h = await sha256(body.token);
    if (h === rawTokenHash(mem)) authorized = true;
  }
  if (!authorized) {
    return json({ ok: false, error: '身份秘钥校验失败，只能修改自己名下的记录' }, 403);
  }

  // 待审核成员只能取消申请（leave）或轮询审核状态（pull），不得读写他人数据
  if (isPendingMember(mem)) {
    if (action === 'leave') {
      const okDel = await sbDelete(sb, `family_members?id=eq.${encodeURIComponent(mem.id)}`);
      if (!okDel) return json({ ok: false, error: '取消申请失败，请稍后再试' }, 502);
      return json({ ok: true, left: true });
    }
    if (action === 'pull') {
      return json({
        ok: true,
        pending: true,
        code,
        memberId: mem.id,
        role: mem.role,
        isCreator: false,
        members: [],
        pendingMembers: [],
        others: [],
        message: '等待家庭创建者确认通过'
      });
    }
    return json({ ok: false, code: 'PENDING_APPROVAL', error: '你的加入申请正在等待家庭创建者确认，通过后即可同步记录' }, 403);
  }

  const creator = isCreatorMember(bundle, mem, userId);

  if (action === 'approve') {
    if (!creator) return json({ ok: false, code: 'FORBIDDEN', error: '只有家庭创建者可以确认加入申请' }, 403);
    if (bundle.approved.length >= 4) {
      return json({ ok: false, error: '家庭成员已满（最多 4 位），请先移除一位成员再通过' }, 400);
    }
    const targetId = String(body.targetMemberId || '').trim();
    const target = bundle.pendingList.find(m => m.id === targetId);
    if (!target) return json({ ok: false, error: '未找到该待确认申请，可能已被处理' }, 404);
    const okUpd = await sbPatch(sb, `family_members?id=eq.${encodeURIComponent(target.id)}`, {
      token_hash: rawTokenHash(target),
      updated_at: new Date().toISOString()
    });
    if (!okUpd) return json({ ok: false, error: '通过申请失败，请稍后重试' }, 502);
    const fresh = await sbLoadFamilyBundle(sb, code, mem.id);
    return json({
      ok: true,
      code,
      isCreator: true,
      child: fresh.fam.child || {},
      members: fresh.members,
      pendingMembers: fresh.pendingMembers,
      others: fresh.others
    });
  }

  if (action === 'reject') {
    if (!creator) return json({ ok: false, code: 'FORBIDDEN', error: '只有家庭创建者可以处理加入申请' }, 403);
    const targetId = String(body.targetMemberId || '').trim();
    const target = bundle.pendingList.find(m => m.id === targetId);
    if (!target) return json({ ok: false, error: '未找到该待确认申请' }, 404);
    const okDel = await sbDelete(sb, `family_members?id=eq.${encodeURIComponent(target.id)}`);
    if (!okDel) return json({ ok: false, error: '拒绝申请失败，请稍后重试' }, 502);
    const fresh = await sbLoadFamilyBundle(sb, code, mem.id);
    return json({
      ok: true,
      code,
      isCreator: true,
      child: fresh.fam.child || {},
      members: fresh.members,
      pendingMembers: fresh.pendingMembers,
      others: fresh.others
    });
  }

  if (action === 'kick') {
    if (!creator) return json({ ok: false, code: 'FORBIDDEN', error: '只有家庭创建者可以移除成员' }, 403);
    const targetId = String(body.targetMemberId || '').trim();
    if (!targetId || targetId === mem.id) {
      return json({ ok: false, error: '不能移除自己，如需退出请使用「退出父母互通」' }, 400);
    }
    const target = bundle.list.find(m => m.id === targetId);
    if (!target) return json({ ok: false, error: '未找到该成员' }, 404);
    const okDel = await sbDelete(sb, `family_members?id=eq.${encodeURIComponent(target.id)}`);
    if (!okDel) return json({ ok: false, error: '移除成员失败，请稍后重试' }, 502);
    const fresh = await sbLoadFamilyBundle(sb, code, mem.id);
    return json({
      ok: true,
      code,
      isCreator: true,
      child: fresh.fam.child || {},
      members: fresh.members,
      pendingMembers: fresh.pendingMembers,
      others: fresh.others
    });
  }

  if (action === 'rotate') {
    if (!creator) return json({ ok: false, code: 'FORBIDDEN', error: '只有家庭创建者可以更换邀请码' }, 403);
    let newCode = genFamilyCode();
    for (let i = 0; i < 4; i++) {
      const exists = await sbGet(sb, `families?code=eq.${encodeURIComponent(newCode)}&select=code`);
      if (!Array.isArray(exists) || !exists.length) break;
      newCode = genFamilyCode();
    }
    const okNew = await sbInsert(sb, 'families', {
      code: newCode,
      child: bundle.fam.child || {},
      created_by: bundle.fam.created_by || userId,
      created_at: new Date().toISOString()
    });
    if (!okNew) return json({ ok: false, error: '生成新邀请码失败，请稍后重试' }, 502);
    const okMove = await sbPatch(sb, `family_members?family_code=eq.${encodeURIComponent(code)}`, {
      family_code: newCode
    });
    if (!okMove) {
      await sbDelete(sb, `families?code=eq.${encodeURIComponent(newCode)}`);
      return json({ ok: false, error: '迁移家庭成员到新码失败，旧码保持有效' }, 502);
    }
    await sbDelete(sb, `families?code=eq.${encodeURIComponent(code)}`);
    const fresh = await sbLoadFamilyBundle(sb, newCode, mem.id);
    return json({
      ok: true,
      code: newCode,
      oldCode: code,
      isCreator: true,
      child: (fresh && fresh.fam && fresh.fam.child) || bundle.fam.child || {},
      members: fresh ? fresh.members : bundle.members,
      pendingMembers: fresh ? fresh.pendingMembers : bundle.pendingMembers,
      others: fresh ? fresh.others : bundle.others
    });
  }

  if (action === 'push') {
    const nowIso = new Date().toISOString();
    const nextRole = (typeof body.role === 'string' && body.role.trim()) ? body.role.trim().slice(0, 16) : mem.role;
    const nextShare = typeof body.sharePromise === 'boolean' ? body.sharePromise : !!mem.share_promise;
    const patch = {
      role: nextRole,
      share_promise: nextShare,
      entries: sanitizeEntries(body.entries, nextShare),
      cards: sanitizeCards(body.cards),
      updated_at: nowIso
    };
    if (userId && !mem.user_id) patch.user_id = userId;
    const patched = await sbPatch(sb, `family_members?id=eq.${encodeURIComponent(mem.id)}`, patch);
    if (!patched) {
      return json({ ok: false, error: '同步到云端家庭失败，请稍后重试' }, 503);
    }

    // 仅家庭创建者可修改共享孩子档案
    if (creator && body.child && typeof body.child === 'object') {
      const nextChild = sanitizeChild(body.child);
      if (bundle.fam && bundle.fam.child && bundle.fam.child.childId) {
        nextChild.childId = bundle.fam.child.childId;
      }
      await sbPatch(sb, `families?code=eq.${encodeURIComponent(code)}`, { child: nextChild });
    }

    const fresh = await sbLoadFamilyBundle(sb, code, mem.id);
    return json({
      ok: true,
      updatedAt: Date.now(),
      isCreator: creator,
      pending: false,
      child: fresh.fam.child || {},
      members: fresh.members,
      pendingMembers: creator ? fresh.pendingMembers : [],
      others: fresh.others
    });
  }

  if (action === 'pull') {
    const fresh = await sbLoadFamilyBundle(sb, code, mem.id);
    return json({
      ok: true,
      isCreator: creator,
      pending: false,
      child: fresh.fam.child || {},
      members: fresh.members,
      pendingMembers: creator ? fresh.pendingMembers : [],
      others: fresh.others
    });
  }

  if (action === 'restore') {
    if (userId && !mem.user_id) {
      await sbPatch(sb, `family_members?id=eq.${encodeURIComponent(mem.id)}`, { user_id: userId });
    }
    const fresh = await sbLoadFamilyBundle(sb, code, mem.id);
    return json({
      ok: true,
      code,
      memberId: mem.id,
      role: mem.role,
      sharePromise: !!mem.share_promise,
      isCreator: creator,
      pending: false,
      child: fresh.fam.child || {},
      members: fresh.members,
      pendingMembers: creator ? fresh.pendingMembers : [],
      mine: {
        entries: sanitizeEntries(mem.entries, true),
        cards: sanitizeCards(mem.cards),
        updatedAt: mem.updated_at ? Date.parse(mem.updated_at) || 0 : 0
      },
      others: fresh.others
    });
  }

  if (action === 'leave') {
    const okDel = await sbDelete(sb, `family_members?id=eq.${encodeURIComponent(mem.id)}`);
    if (!okDel) return json({ ok: false, error: '退出互通失败，请稍后再试' }, 502);
    const left = await sbGet(sb, `family_members?family_code=eq.${encodeURIComponent(code)}&select=id&limit=1`);
    if (Array.isArray(left) && left.length === 0) {
      await sbDelete(sb, `families?code=eq.${encodeURIComponent(code)}`);
    }
    return json({ ok: true, left: true });
  }

  return json({ ok: false, error: '不支持的操作' }, 400);
}

/* ==================== KV 兜底后端 ==================== */
async function kvGetJson(kv, key) {
  const raw = await kv.get(key);
  if (!raw) return null;
  if (typeof raw === 'object') return raw;
  try { return JSON.parse(raw); } catch (e) { return null; }
}
async function kvPutJson(kv, key, obj) {
  await kv.put(key, JSON.stringify(obj));
}
async function verifyKvMember(meta, memberId, token) {
  if (!meta || !Array.isArray(meta.members)) return null;
  const mem = meta.members.find(m => m.id === memberId);
  if (!mem || !token) return null;
  const h = await sha256(token);
  return h === mem.tokenHash ? mem : null;
}
function publicKvMembers(meta) {
  return (meta.members || []).map(m => ({ id: m.id, role: m.role, sharePromise: !!m.sharePromise, joinedAt: m.joinedAt }));
}
async function loadKvOthers(kv, code, meta, myId) {
  const others = [];
  for (const m of (meta.members || [])) {
    if (m.id === myId) continue;
    const data = await kvGetJson(kv, `fam:${code}:m:${m.id}`) || { entries: {}, cards: [], updatedAt: 0 };
    others.push({
      id: m.id, role: m.role, sharePromise: !!m.sharePromise, updatedAt: data.updatedAt || 0,
      entries: sanitizeEntries(data.entries, !!m.sharePromise), cards: sanitizeCards(data.cards)
    });
  }
  return others;
}

async function handleKV(kv, body) {
  const action = body.action;
  if (action === 'create') {
    let code = genFamilyCode();
    for (let i = 0; i < 4; i++) { if (!(await kv.get(`fam:${code}:meta`))) break; code = genFamilyCode(); }
    const memberId = 'm_' + randomHex(6), token = randomHex(18), tokenHash = await sha256(token);
    const role = String(body.role || '爸爸').trim().slice(0, 16) || '爸爸';
    const sharePromise = !!body.sharePromise, now = Date.now();
    const meta = { code, created: now, child: sanitizeChild(body.child), members: [{ id: memberId, role, tokenHash, sharePromise, joinedAt: now }] };
    const mine = { entries: sanitizeEntries(body.entries, sharePromise), cards: sanitizeCards(body.cards), updatedAt: now };
    await kvPutJson(kv, `fam:${code}:meta`, meta);
    await kvPutJson(kv, `fam:${code}:m:${memberId}`, mine);
    return json({ ok: true, code, memberId, token, role, sharePromise, child: meta.child, members: publicKvMembers(meta), others: [] });
  }
  if (action === 'join') {
    const code = normCode(body.code);
    if (!code) return json({ ok: false, error: '请先输入家庭码' }, 400);
    const meta = await kvGetJson(kv, `fam:${code}:meta`);
    if (!meta) return json({ ok: false, error: '没找到这个家庭码，请检查有没有输错' }, 404);
    if ((meta.members || []).length >= 4) return json({ ok: false, error: '这个家庭成员人数已满（最多 4 位）' }, 400);
    const memberId = 'm_' + randomHex(6), token = randomHex(18), tokenHash = await sha256(token);
    const role = String(body.role || '妈妈').trim().slice(0, 16) || '妈妈';
    const sharePromise = !!body.sharePromise, now = Date.now();
    meta.members.push({ id: memberId, role, tokenHash, sharePromise, joinedAt: now });
    await kvPutJson(kv, `fam:${code}:meta`, meta);
    await kvPutJson(kv, `fam:${code}:m:${memberId}`, { entries: sanitizeEntries(body.entries, sharePromise), cards: sanitizeCards(body.cards), updatedAt: now });
    const others = await loadKvOthers(kv, code, meta, memberId);
    return json({ ok: true, code, memberId, token, role, sharePromise, child: meta.child, members: publicKvMembers(meta), others });
  }
  const code = normCode(body.code);
  const meta = code ? await kvGetJson(kv, `fam:${code}:meta`) : null;
  if (!meta) return json({ ok: false, error: '家庭不存在或已失效' }, 404);
  const mem = await verifyKvMember(meta, body.memberId, body.token);
  if (!mem) return json({ ok: false, error: '身份秘钥校验失败，只能修改自己名下的记录' }, 403);
  if (action === 'push') {
    const now = Date.now();
    let changed = false;
    if (typeof body.role === 'string' && body.role.trim() && body.role.trim().slice(0, 16) !== mem.role) { mem.role = body.role.trim().slice(0, 16); changed = true; }
    if (typeof body.sharePromise === 'boolean' && body.sharePromise !== !!mem.sharePromise) { mem.sharePromise = body.sharePromise; changed = true; }
    if (body.child && typeof body.child === 'object') { meta.child = sanitizeChild(body.child); changed = true; }
    if (changed) await kvPutJson(kv, `fam:${code}:meta`, meta);
    await kvPutJson(kv, `fam:${code}:m:${mem.id}`, { entries: sanitizeEntries(body.entries, !!mem.sharePromise), cards: sanitizeCards(body.cards), updatedAt: now });
    return json({ ok: true, updatedAt: now, child: meta.child, members: publicKvMembers(meta), others: await loadKvOthers(kv, code, meta, mem.id) });
  }
  if (action === 'pull') {
    return json({ ok: true, child: meta.child, members: publicKvMembers(meta), others: await loadKvOthers(kv, code, meta, mem.id) });
  }
  if (action === 'restore') {
    const mine = await kvGetJson(kv, `fam:${code}:m:${mem.id}`) || { entries: {}, cards: [], updatedAt: 0 };
    return json({ ok: true, code, memberId: mem.id, role: mem.role, sharePromise: !!mem.sharePromise, child: meta.child, members: publicKvMembers(meta), mine, others: await loadKvOthers(kv, code, meta, mem.id) });
  }
  if (action === 'leave') {
    meta.members = (meta.members || []).filter(m => m.id !== mem.id);
    await kvPutJson(kv, `fam:${code}:meta`, meta);
    if (typeof kv.delete === 'function') {
      try { await kv.delete(`fam:${code}:m:${mem.id}`); } catch (e) {}
    }
    return json({ ok: true, left: true });
  }
  return json({ ok: false, error: '不支持的操作' }, 400);
}

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS });
}

export async function onRequestPost(context) {
  try {
    const body = await context.request.json().catch(() => null);
    if (!body || !body.action) return json({ ok: false, error: '缺少操作类型' }, 400);

    const sb = getSb(context);
    if (sb) return await handleSupabase(sb, context, body);

    const kv = getKV(context);
    if (kv) return await handleKV(kv, body);

    return json({ ok: false, code: 'NO_STORAGE', error: '云端存储还没配置好' }, 503);
  } catch (err) {
    return json({ ok: false, error: '同步暂时失败，已保存在你手机本地' }, 500);
  }
}
