// 使用 Node.js 内置模块检查开源包，不需要真实凭据或外部服务。
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { Script } from 'node:vm';

const url = path => new URL('../' + path, import.meta.url);
const read = path => readFileSync(url(path), 'utf8');
const html = read('index.html');
const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
assert(scripts.length > 0);
for (const [, attrs, body] of scripts) {
  const src = attrs.match(/\bsrc=["']([^"']+)["']/)?.[1];
  new Script(src ? read(src) : body, { filename: src || 'index.html' });
}

const sw = read('sw.js');
new Script(sw, { filename: 'sw.js' });
const assets = sw.match(/const ASSETS\s*=\s*\[([^\]]+)\]/)?.[1];
assert(assets, '未找到离线资源清单');
const paths = [...assets.matchAll(/['"]([^'"]+)['"]/g)].map(m => m[1]);
assert(paths.includes('./index.html') && paths.includes('./stages.js'));
for (const path of paths) assert(statSync(url(path)).isFile() || path === './', path);
for (const icon of JSON.parse(read('manifest.json')).icons) assert(paths.includes(icon.src));
JSON.parse(read('edgeone.json'));
console.log('通过前端脚本、PWA 资源及配置检查');

const cases = [
  ['auth', {}, 503, 'NO_CLOUD'],
  ['sync', {}, 503, 'NO_CLOUD'],
  ['family', { action: 'join' }, 503, 'NO_STORAGE'],
  ['ai', {}, 503, 'NO_KEY'],
  ['feedback', {}, 401, 'LOGIN_REQUIRED'],
];
for (const [name, body, status, code] of cases) {
  const api = await import(url('edge-functions/api/' + name + '.js'));
  assert.equal((await api.onRequestOptions()).status, 204, name);
  const request = new Request('https://example.invalid/api/' + name, {
    method: 'POST', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' }
  });
  const response = await api.onRequestPost({ request, env: {} });
  assert.equal(response.status, status, name);
  const result = await response.json();
  assert.equal(result.ok, false, name);
  assert.equal(result.code, code, name);
  console.log('通过 /api/' + name + ' 未配置服务时的响应检查');
}
