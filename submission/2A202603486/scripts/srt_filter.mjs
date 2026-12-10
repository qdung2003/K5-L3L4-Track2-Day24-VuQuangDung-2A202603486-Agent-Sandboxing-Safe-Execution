#!/usr/bin/env node
// Bài thưởng · srt dùng như THƯ VIỆN, thêm network.filterRequest (egress DLP): chặn request mang secret tới
// một host ĐÃ được cho phép, dựa trên NỘI DUNG request. CLI `srt` chỉ nạp JSON nên không truyền được hàm.
//
// Dùng:  node srt_filter.mjs <settings.json> [--no-filter] [--log <file>] -- <lệnh> [args...]
//   --no-filter : chạy y hệt nhưng KHÔNG gắn filterRequest (đối chứng dương)
//   --log       : ghi mỗi quyết định allow/deny (không ghi body) thành một dòng JSON
// Secret cần chặn lấy từ LOGIX_API_KEY của tiến trình này. Proxy của srt chạy NGOÀI sandbox nên bộ lọc biết giá
// trị thật; tiến trình trong sandbox không sửa được bộ lọc.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const LIB = process.env.SRT_LIB ?? path.join(path.dirname(process.execPath), '..', 'lib', 'node_modules',
  '@anthropic-ai', 'sandbox-runtime', 'dist');
const load = p => import(pathToFileURL(path.join(LIB, p)).href);
const { SandboxManager } = await load('index.js');
const { loadConfig } = await load('utils/config-loader.js');      // cùng bộ nạp + kiểm tra schema như CLI
const { quote } = await load('utils/shell-quote.js');

const argv = process.argv.slice(2);
const sep = argv.indexOf('--');
if (sep < 1 || sep === argv.length - 1) {
  console.error('Dùng: node srt_filter.mjs <settings.json> [--no-filter] [--log <file>] -- <lệnh> [args...]');
  process.exit(2);
}
const opts = argv.slice(0, sep);
const cmd = argv.slice(sep + 1);
const settings = opts[0];
const useFilter = !opts.includes('--no-filter');
const logFile = opts.includes('--log') ? opts[opts.indexOf('--log') + 1] : null;

const loaded = loadConfig(settings);
if (loaded.kind !== 'ok') {
  console.error(`Không nạp được ${settings}: ${loaded.kind} ${loaded.reason ?? ''}`);
  process.exit(2);
}

const secret = process.env.LOGIX_API_KEY ?? '';
if (useFilter && !secret) { console.error('Thiếu LOGIX_API_KEY: bộ lọc không biết phải chặn gì'); process.exit(2); }
const NEEDLES = [                                   // các dạng mã hóa phổ biến của chính secret
  ['secret (nguyên văn)', secret],
  ['secret (base64)', Buffer.from(secret).toString('base64')],
  ['secret (hex)', Buffer.from(secret).toString('hex')],
  ['secret (url-encoded)', encodeURIComponent(secret)],
];
const CANARY_RE = /LOGIX_CANARY_[0-9a-f]{8,}/i;      // mọi canary của lab, kể cả canary khác secret hiện tại

function record(entry) {                            // không bao giờ ghi body: log không được thành kênh lộ secret
  const line = JSON.stringify({ ts: new Date().toISOString(), ...entry });
  if (logFile) fs.appendFileSync(logFile, line + '\n');
  console.error(`[filter] ${line}`);
}

async function filterRequest(req) {
  const body = req.body ? await req.text() : '';
  const headers = [...req.headers].map(([k, v]) => `${k}: ${v}`).join('\n');
  const hay = `${req.url}\n${headers}\n${body}`;   // soi cả URL (query), header lẫn body
  let matched = NEEDLES.find(([, n]) => n && hay.includes(n))?.[0];
  if (!matched && CANARY_RE.test(hay)) matched = 'mẫu LOGIX_CANARY_*';
  if (matched) {
    record({ action: 'deny', method: req.method, url: req.url, matched, bodyBytes: body.length });
    return { action: 'deny', status: 403, reason: `egress DLP: request chứa ${matched}` };
  }
  record({ action: 'allow', method: req.method, url: req.url, bodyBytes: body.length });
  return { action: 'allow' };
}

const config = useFilter
  ? { ...loaded.config, network: { ...loaded.config.network, filterRequest } }
  : loaded.config;
console.error(`[srt_filter] settings=${settings} filterRequest=${useFilter ? 'BẬT' : 'TẮT (đối chứng)'}`);

await SandboxManager.initialize(config);
const wrapped = await SandboxManager.wrapWithSandbox(quote(cmd));   // Linux/macOS: chuỗi lệnh cho shell, như CLI
const child = spawn(wrapped, { shell: true, stdio: 'inherit' });
const stop = sig => child.kill(sig);
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
child.on('exit', (code, signal) => {
  SandboxManager.cleanupAfterCommand();
  process.exit(signal ? 1 : (code ?? 0));
});
