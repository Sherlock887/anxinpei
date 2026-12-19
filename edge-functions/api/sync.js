// EdgeOne Makers Edge Function: POST /api/sync
// v16 个人全量私有云同步（Supabase PostgreSQL user_vaults）
// v16 加固：
//   - 严格校验所有 entries 日期键（/^\d{4}-\d{2}-\d{2}$/，含 children 内），彻底封死导入/同步畸形键注入
//   - 强制要求整数 baseRev（缺失直接返回 409 CONFLICT），移除客户端 force 绕过参数
//   - 原子条件更新 CAS（首次无 merge-duplicates POST，更新用 PATCH ...&updated_at=eq.<prev>），并发竞态 0 行更新一律返回 409 CONFLICT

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

async function verifyUser(sb, request) {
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

function safeId(raw, fallbackPrefix) {
  const s = String(raw || '').trim();
  if (SAFE_ID_RE.test(s)) return s;
  return `${fallbackPrefix}_${Math.random().toString(36).slice(2, 10)}`;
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

function sanitizeTombstones(raw, keyRe = SAFE_ID_RE) {
  const out = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  const pairs = [];
  for (const k of Object.keys(raw)) {
    if (!keyRe.test(k)) continue;
    const ts = Number(raw[k]);
    if (Number.isFinite(ts) && ts > 0) pairs.push([k, ts]);
  }
  // 保留最新的 500 条删除墓碑，避免保留最老丢掉最新
  pairs.sort((a, b) => b[1] - a[1]);
  for (const [k, ts] of pairs.slice(0, 500)) out[k] = ts;
  return out;
}

function sanitizeChildrenMap(rawChildren) {
  if (!rawChildren || typeof rawChildren !== 'object' || Array.isArray(rawChildren)) return null;
  const out = {};
  const keys = Object.keys(rawChildren).slice(0, 12);
  for (const k of keys) {
    if (!SAFE_ID_RE.test(k)) continue;
    const c = rawChildren[k];
    if (!c || typeof c !== 'object') continue;
    out[k] = {
      id: k,
      profile: (c.profile && typeof c.profile === 'object') ? c.profile : {},
      entries: sanitizeEntriesMap(c.entries),
      deletedEntries: sanitizeTombstones(c.deletedEntries, DATE_KEY_RE),
      cards: sanitizeCardList(c.cards),
      phrases: Array.isArray(c.phrases) ? c.phrases.slice(0, 200) : [],
      starred: Array.isArray(c.starred) ? c.starred.slice(0, 200) : [],
      weeklyAI: (c.weeklyAI && typeof c.weeklyAI === 'object') ? c.weeklyAI : null,
      familyCode: (typeof c.familyCode === 'string' && c.familyCode.length <= 24) ? c.familyCode : ''
    };
  }
  return Object.keys(out).length ? out : null;
}

function sanitizeVault(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const children = sanitizeChildrenMap(raw.children);
  const activeChildId = (typeof raw.activeChildId === 'string' && SAFE_ID_RE.test(raw.activeChildId))
    ? raw.activeChildId
    : (children ? Object.keys(children)[0] : 'c_main');
  const out = {
    profile: (raw.profile && typeof raw.profile === 'object') ? raw.profile : {},
    entries: sanitizeEntriesMap(raw.entries),
    deletedEntries: sanitizeTombstones(raw.deletedEntries, DATE_KEY_RE),
    cards: sanitizeCardList(raw.cards),
    phrases: Array.isArray(raw.phrases) ? raw.phrases.slice(0, 200) : [],
    starred: Array.isArray(raw.starred) ? raw.starred.slice(0, 200) : [],
    settings: (raw.settings && typeof raw.settings === 'object') ? raw.settings : { signals: '', code: '' },
    weeklyAI: (raw.weeklyAI && typeof raw.weeklyAI === 'object') ? raw.weeklyAI : null,
    activeChildId,
    children,
    deletedCards: sanitizeTombstones(raw.deletedCards),
    deletedPhrases: sanitizeTombstones(raw.deletedPhrases),
    deletedChildren: sanitizeTombstones(raw.deletedChildren),
    rev: Number.isInteger(raw.rev) && raw.rev >= 0 ? raw.rev : 0,
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt.slice(0, 40) : ''
  };
  if (JSON.stringify(out).length > 2 * 1024 * 1024) return null;
  return out;
}

function readServerRev(row) {
  if (!row || !row.vault || typeof row.vault !== 'object') return 0;
  if (Number.isInteger(row.vault.rev) && row.vault.rev >= 0) return row.vault.rev;
  return 1;
}

async function fetchCurrentRow(sb, userId) {
  const res = await fetch(`${sb.url}/rest/v1/user_vaults?user_id=eq.${encodeURIComponent(userId)}&select=vault,updated_at`, {
    method: 'GET',
    headers: sbHeaders(sb.key)
  });
  if (!res.ok) return { ok: false, row: null };
  const rows = await res.json().catch(() => []);
  return { ok: true, row: (Array.isArray(rows) && rows.length) ? rows[0] : null };
}

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS });
}

export async function onRequestPost(context) {
  try {
    const sb = getSb(context);
    if (!sb) {
      return json({ ok: false, code: 'NO_CLOUD', error: '云端同步服务还没配置好' }, 503);
    }

    const user = await verifyUser(sb, context.request);
    if (!user) {
      return json({ ok: false, code: 'SESSION_EXPIRED', error: '登录已过期，请重新登录' }, 401);
    }

    const body = await context.request.json().catch(() => null);
    if (!body || !body.action) {
      return json({ ok: false, error: '缺少操作类型' }, 400);
    }

    if (body.action === 'pull') {
      const cur = await fetchCurrentRow(sb, user.id);
      if (!cur.ok) {
        return json({ ok: false, error: '拉取云端备份失败' }, 502);
      }
      return json({
        ok: true,
        vault: cur.row ? cur.row.vault : null,
        rev: readServerRev(cur.row),
        updatedAt: cur.row ? cur.row.updated_at : null
      });
    }

    if (body.action === 'push') {
      const vault = sanitizeVault(body.vault);
      if (!vault) {
        return json({ ok: false, error: '备份数据格式不对或超出大小限制' }, 400);
      }

      const cur = await fetchCurrentRow(sb, user.id);
      if (!cur.ok) {
        return json({ ok: false, error: '读取云端状态失败，已中止覆盖，请稍后重试' }, 502);
      }

      const existing = cur.row;
      const serverRev = readServerRev(existing);
      const hasValidBaseRev = Number.isInteger(body.baseRev) && body.baseRev >= 0;

      // 缺少 baseRev 或 baseRev 与云端不一致（落后或超前）：一律 409 CONFLICT（严禁客户端 force 覆盖）
      if (!hasValidBaseRev || (existing && existing.vault && body.baseRev !== serverRev)) {
        return json({
          ok: false,
          code: 'CONFLICT',
          error: '检测到云端有更新的记录，正在自动合并…',
          vault: existing ? existing.vault : null,
          rev: serverRev,
          updatedAt: existing ? existing.updated_at : null
        }, 409);
      }

      const nextRev = serverRev + 1;
      const nowIso = new Date().toISOString();
      vault.rev = nextRev;
      vault.updatedAt = nowIso;
      const displayRole = String((vault.profile && vault.profile.me) || '爸爸').slice(0, 16);

      if (!existing) {
        // 首次写入：不带 merge-duplicates，并发首写只有一个能成功，其余 409
        const ins = await fetch(`${sb.url}/rest/v1/user_vaults`, {
          method: 'POST',
          headers: sbHeaders(sb.key, { 'Prefer': 'return=representation' }),
          body: JSON.stringify({
            user_id: user.id,
            email: user.email || '',
            display_role: displayRole,
            vault,
            updated_at: nowIso
          })
        });
        if (ins.status === 409) {
          const latest = await fetchCurrentRow(sb, user.id);
          return json({
            ok: false,
            code: 'CONFLICT',
            error: '检测到并发同步，正在自动合并…',
            vault: latest.row ? latest.row.vault : null,
            rev: readServerRev(latest.row),
            updatedAt: latest.row ? latest.row.updated_at : null
          }, 409);
        }
        if (!ins.ok) return json({ ok: false, error: '云端保存失败，请稍后重试' }, 502);
        return json({ ok: true, rev: nextRev, updatedAt: nowIso });
      }

      // 原子条件更新 CAS：按 user_id + 旧 updated_at 精确匹配，0 行更新说明发生并发写入 -> 409
      const patchUrl = `${sb.url}/rest/v1/user_vaults?user_id=eq.${encodeURIComponent(user.id)}&updated_at=eq.${encodeURIComponent(existing.updated_at)}`;
      const upd = await fetch(patchUrl, {
        method: 'PATCH',
        headers: sbHeaders(sb.key, { 'Prefer': 'return=representation' }),
        body: JSON.stringify({
          email: user.email || '',
          display_role: displayRole,
          vault,
          updated_at: nowIso
        })
      });
      if (!upd.ok) {
        return json({ ok: false, error: '云端保存失败，请稍后重试' }, 502);
      }
      const rows = await upd.json().catch(() => []);
      if (!Array.isArray(rows) || rows.length === 0) {
        const latest = await fetchCurrentRow(sb, user.id);
        return json({
          ok: false,
          code: 'CONFLICT',
          error: '检测到并发同步，正在自动合并…',
          vault: latest.row ? latest.row.vault : null,
          rev: readServerRev(latest.row),
          updatedAt: latest.row ? latest.row.updated_at : null
        }, 409);
      }
      return json({ ok: true, rev: nextRev, updatedAt: nowIso });
    }

    return json({ ok: false, error: '不支持的操作' }, 400);
  } catch (err) {
    return json({ ok: false, error: '云端同步暂时开小差了' }, 500);
  }
}
