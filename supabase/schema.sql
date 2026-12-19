-- 安心陪 (Anxinpei) · Supabase PostgreSQL 数据库初始化脚本
-- 在 Supabase 控制台 → SQL Editor 中直接执行即可

begin;

-- 1. 个人全量私有云保险箱（每个登录用户一行，JSONB 存档案/记录/墓碑/版本号）
create table if not exists public.user_vaults (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_role text default '爸爸',
  vault jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

-- 2. 家庭互通组主表（仅创建者可修改共享孩子档案、换码、审核与移除成员）
create table if not exists public.families (
  code text primary key,
  child jsonb not null default '{}'::jsonb,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

-- 3. 家庭成员表（各自写各自的行，后端强隔离；未审核成员 token_hash 以 pending: 前缀标记）
create table if not exists public.family_members (
  id text primary key,
  family_code text not null references public.families(code) on delete cascade,
  user_id uuid references auth.users(id) on delete set null,
  role text not null default '爸爸',
  token_hash text not null,
  share_promise boolean not null default false,
  entries jsonb not null default '{}'::jsonb,
  cards jsonb not null default '[]'::jsonb,
  joined_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_family_members_code on public.family_members(family_code);
create index if not exists idx_family_members_user on public.family_members(user_id);

-- 4. 原子 CAS 限流表（AI 个人/全站额度、登录防爆破锁、注册/重发/加入/反馈限频）
create table if not exists public.ai_rate_limits (
  rl_key text primary key,
  used integer not null default 0,
  updated_at timestamptz not null default now()
);

-- 5. 开启行级安全（RLS）：本应用所有数据写入均由后端 Edge Functions 使用 Service Role Key 鉴权代理，
--    因此对匿名/客户端直连默认全部拒绝，避免数据表被直接暴露读写。
alter table public.user_vaults enable row level security;
alter table public.families enable row level security;
alter table public.family_members enable row level security;
alter table public.ai_rate_limits enable row level security;

-- 即使数据库项目的默认表权限不同，也只给后端开放所需的读写权限。
revoke all on table public.user_vaults, public.families, public.family_members, public.ai_rate_limits
  from public, anon, authenticated;
grant select, insert, update, delete on table public.user_vaults, public.families, public.family_members, public.ai_rate_limits
  to service_role;

commit;
