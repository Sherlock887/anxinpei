// EdgeOne Makers Edge Function: POST /api/feedback
// v31 安全加固版：
//   - 强制校验 Supabase 登录态（杜绝匿名脚本刷爆站长邮箱与 Resend 发信额度）
//   - 请求体最大 8KB
//   - 双层原子 CAS 每日限流（单用户 3 条/天 + 全站 20 条/天），DB 异常 fail-closed

const CORS = {
  'Content-Type': 'application/json; charset=UTF-8',
  'Cache-Control': 'no-store',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin'
};

const MAX_BODY_BYTES = 8192;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: CORS });
}

function getEnv(ctx, name) {
  if (ctx && ctx.env && ctx.env[name] !== undefined) return ctx.env[name];
  if (typeof globalThis !== 'undefined' && globalThis[name] !== undefined) return globalThis[name];
  return undefined;
}

function todayKey() {
  return new Date(Date.now() + 8 * 3600 * 1000).toISOString().slice(0, 10);
}

async function verifyBearerUser(sbUrl, sbKey, request) {
  if (!sbUrl || !sbKey || !request) return null;
  const authHeader = request.headers.get('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!token) return null;
  try {
    const res = await fetch(`${sbUrl}/auth/v1/user`, {
      method: 'GET',
      headers: { 'apikey': sbKey, 'Authorization': `Bearer ${token}` }
    });
    if (!res.ok) return null;
    const u = await res.json().catch(() => null);
    return u && u.id ? u : null;
  } catch (e) {
    return null;
  }
}

// 原子 CAS 每日计数（DB 异常一律 fail-closed，绝不放行）
async function reserveDailyCap(sbUrl, sbKey, rlKey, limit) {
  if (!sbUrl || !sbKey) return { allowed: false, dbError: true };
  const hdr = { 'apikey': sbKey, 'Authorization': `Bearer ${sbKey}`, 'Content-Type': 'application/json' };
  for (let attempt = 0; attempt < 5; attempt++) {
    const r = await fetch(`${sbUrl}/rest/v1/ai_rate_limits?rl_key=eq.${encodeURIComponent(rlKey)}&select=used`, {
      method: 'GET',
      headers: hdr
    }).catch(() => null);
    if (!r || !r.ok) return { allowed: false, dbError: true };
    const rows = await r.json().catch(() => null);
    if (!Array.isArray(rows)) return { allowed: false, dbError: true };

    const nowIso = new Date().toISOString();
    if (!rows.length) {
      const ins = await fetch(`${sbUrl}/rest/v1/ai_rate_limits`, {
        method: 'POST',
        headers: Object.assign({}, hdr, { 'Prefer': 'return=representation' }),
        body: JSON.stringify({ rl_key: rlKey, used: 1, updated_at: nowIso })
      }).catch(() => null);
      if (ins && ins.ok) return { allowed: true, used: 1 };
      if (ins && ins.status === 409) continue;
      return { allowed: false, dbError: true };
    }

    const prevUsed = parseInt(rows[0].used, 10) || 0;
    if (prevUsed >= limit) return { allowed: false, used: prevUsed };

    const patch = await fetch(`${sbUrl}/rest/v1/ai_rate_limits?rl_key=eq.${encodeURIComponent(rlKey)}&used=eq.${prevUsed}`, {
      method: 'PATCH',
      headers: Object.assign({}, hdr, { 'Prefer': 'return=representation' }),
      body: JSON.stringify({ used: prevUsed + 1, updated_at: nowIso })
    }).catch(() => null);
    if (!patch || !patch.ok) return { allowed: false, dbError: true };
    const upd = await patch.json().catch(() => []);
    if (Array.isArray(upd) && upd.length > 0) return { allowed: true, used: prevUsed + 1 };
  }
  return { allowed: false, dbError: true };
}

function escHtml(s) {
  return String(s || '').replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS });
}

export async function onRequestPost(context) {
  try {
    const rawText = await context.request.text();
    if (!rawText || rawText.length > MAX_BODY_BYTES) {
      return json({ ok: false, error: '反馈内容过长，请精简后再提交' }, 413);
    }
    let body = null;
    try { body = JSON.parse(rawText); } catch (e) {}
    if (!body || typeof body !== 'object') {
      return json({ ok: false, error: '请求格式不对' }, 400);
    }

    const sbUrl = String(getEnv(context, 'SUPABASE_URL') || '').trim().replace(/\/+$/, '');
    const sbKey = String(getEnv(context, 'SUPABASE_SERVICE_ROLE_KEY') || '').trim();
    const authUser = await verifyBearerUser(sbUrl, sbKey, context.request);
    if (!authUser || !authUser.id) {
      return json({ ok: false, code: 'LOGIN_REQUIRED', error: '为防止垃圾邮件骚扰，请先登录后再提交反馈' }, 401);
    }

    const typeMap = { bug: '遇到问题', idea: '功能建议', scene: '想要新场景', other: '其他反馈' };
    const kind = typeMap[body.kind] || '意见反馈';
    const content = String(body.content || '').trim().slice(0, 1500);
    const contact = String(body.contact || '').trim().slice(0, 100);
    const meta = (body.meta && typeof body.meta === 'object') ? body.meta : {};

    if (content.length < 4) {
      return json({ ok: false, error: '请至少写 4 个字告诉我们具体情况哦' }, 400);
    }

    const dayStr = todayKey();
    const userDailyLimit = Math.max(1, parseInt(getEnv(context, 'FEEDBACK_USER_DAILY_LIMIT') || '3', 10) || 3);
    const globalDailyLimit = Math.max(5, parseInt(getEnv(context, 'FEEDBACK_GLOBAL_DAILY_LIMIT') || '20', 10) || 20);

    const userCap = await reserveDailyCap(sbUrl, sbKey, `rl:fb:u:${dayStr}:${authUser.id}`, userDailyLimit);
    if (!userCap.allowed) {
      if (userCap.dbError) return json({ ok: false, error: '反馈服务暂时繁忙，请稍后再试' }, 503);
      return json({ ok: false, code: 'RATE_LIMIT', error: `今天已经提交 ${userDailyLimit} 条反馈啦，非常感谢，明天还可以继续提建议` }, 429);
    }

    const globalCap = await reserveDailyCap(sbUrl, sbKey, `rl:fb:global:${dayStr}`, globalDailyLimit);
    if (!globalCap.allowed) {
      if (globalCap.dbError) return json({ ok: false, error: '反馈服务暂时繁忙，请稍后再试' }, 503);
      return json({ ok: false, code: 'GLOBAL_RATE_LIMIT', error: '今日全站反馈名额已满，明天 0 点自动恢复，感谢你的热心建议' }, 429);
    }

    const resendKey = String(getEnv(context, 'RESEND_API_KEY') || '').trim();
    const toEmail = String(getEnv(context, 'FEEDBACK_TO_EMAIL') || '').trim();
    const fromEmail = String(getEnv(context, 'FEEDBACK_FROM_EMAIL') || '').trim();
    if (!resendKey || !toEmail || !fromEmail) {
      return json({ ok: false, code: 'NOT_CONFIGURED', error: '反馈通道正在配置中，请稍后再试' }, 503);
    }

    const version = String(meta.version || 'v31').slice(0, 20);
    const stage = String(meta.stage || '').slice(0, 24);
    const ua = String(context.request.headers.get('user-agent') || '').slice(0, 240);
    const nowStr = new Date(Date.now() + 8 * 3600 * 1000).toISOString().replace('T', ' ').slice(0, 19);

    const html = `
      <div style="font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Microsoft YaHei',sans-serif;max-width:520px;margin:0 auto;padding:20px;color:#191816;line-height:1.6">
        <div style="font-size:12px;color:#A84E32;font-weight:700">安心陪 · 用户反馈（${escHtml(kind)}）</div>
        <h2 style="margin:8px 0 14px;font-size:18px">${escHtml(kind)} · ${escHtml(version)}</h2>
        <div style="background:#F6F4EF;border-radius:12px;padding:14px 16px;white-space:pre-wrap;font-size:14.5px">${escHtml(content)}</div>
        <div style="margin-top:14px;font-size:12.5px;color:#6E6961">
          <div><b>提交账号：</b>${escHtml(authUser.email || authUser.id)}</div>
          <div><b>所留联系方式：</b>${escHtml(contact || '未另留')}</div>
          <div><b>年龄阶段：</b>${escHtml(stage || '未知')}</div>
          <div><b>提交时间：</b>${escHtml(nowStr)} (UTC+8)</div>
          <div><b>设备信息：</b>${escHtml(ua)}</div>
        </div>
      </div>`;

    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${resendKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: fromEmail,
        to: [toEmail],
        subject: `【安心陪反馈 · ${kind}】${content.slice(0, 26)}`,
        html
      })
    });

    if (!res.ok) {
      return json({ ok: false, error: '反馈发送暂时失败，请稍后再试' }, 502);
    }

    return json({ ok: true, message: '收到啦！非常感谢你帮我们把安心陪打磨得更好。' });
  } catch (e) {
    return json({ ok: false, error: '网络有点慢，请稍后再试' }, 500);
  }
}
