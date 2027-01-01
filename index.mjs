// magpie-plugin-qwenwork-affiliate — 千问办公 QwenWork 增强版（provider id: qwenwork-affiliate）
// 完全自研：独立于 magpie-plugin-qoder 的 qwenwork 槽位（不占用 qwenwork / qwenwork-intl），
// 仅注册 1 个国内区 provider：qwenwork-affiliate，避免污染供应商列表。
// 功能：
//  1. 官方设备流登录（本地 PKCE -> gateway.qwenwork.cn/device/selectAccounts -> /api/v1/deviceToken/poll），自开独立 Google Chrome。
//  2. 读取本机桌面端登录态（%APPDATA%/QwenWorkCN/Local State + auth-v2.dat，DPAPI + AES-256-GCM 纯 Node 解密，仅只读）。
//  3. 确认型个人基础版积分签到（checkin）：
//     - 预查 account-context 与 wallets，确认身份为个人（非企业共享身份 is_biz）；
//     - 检查个人基础版 daily_credits / monthly_credits 是否已发放（服务端按日/按月自动入账，无人工 claim 端点）；
//     - 若 prod 网关存在 daily-credit-notice/claim 路由（先只读预查余额，谨慎处理 404 unsupported）则尝试一次幂等确认；
//     - 所有分支（done / claimed / ineligible / inactive / failed）均带明确 until（默认次日北京时间 00:20；限流按 Retry-After 至少 1 小时）
//       与非过期的 signIn:"kept"，绝不每 30 分钟重试。
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { launchChromeWindow } from "./chrome-login.mjs";

const PROVIDER_ID = "qwenwork-affiliate";
const GATEWAY = "https://gateway.qwenwork.cn";
const CLIENT_ID = "e883ade2-e6e3-4d6d-adf7-f92ceff5fdcb";
const REDIRECT_URI = "qwenwork-cn://";
const COSY_VERSION = "1.1.59";
const APP = { version: "1.2.1", release: "1.2.1-26092107" };

const CHAT_URL = `${GATEWAY}/algo/api/v2/service/pro/sse/agent_chat_generation?FetchKeys=llm_model_result&AgentId=agent_common&Encode=1`;
const MODEL_LIST_URL = `${GATEWAY}/algo/api/v2/model/list?Encode=1`;
const ACCOUNT_CONTEXT_URL = `${GATEWAY}/api/v1/adapter/user/account-context?include=user,plan,quota,page,data_sharing`;
const ACCOUNT_CONTEXT_BASIC = `${GATEWAY}/api/v1/adapter/user/account-context?include=user,plan,quota`;
const WALLETS_URL = `${GATEWAY}/api/v1/adapter/user/wallets`;
const BALANCE_URL = `${GATEWAY}/api/v1/adapter/user/balance`;
const DEVICE_SESSIONS_URL = `${GATEWAY}/api/desktop-sessions`;
const CHAT_MODES_URL = `${GATEWAY}/api/desktop/chat-modes`;
const DAILY_CREDIT_CLAIM_PATH = "/api/v1/adapter/user/daily-credit-notice/claim";

const QWENWORK_RSA_KEY = [
  "-----BEGIN PUBLIC KEY-----",
  "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDA8iMH5c02LilrsERw9t6Pv5Nc",
  "4k6Pz1EaDicBMpdpxKduSZu5OANqUq8er4GM95omAGIOPOh+Nx0spthYA2BqGz+l",
  "6HRkPJ7S236FZz73In/KVuLnwI8JJ2CbuJap8kvheCCZpmAWpb/cPx/3Vr/J6I17",
  "XcW+ML9FoCI6AOvOzwIDAQAB",
  "-----END PUBLIC KEY-----",
].join("\n");

// 静态 14 模型兜底目录（裸 id 为上游模型 key）
const STATIC_MODELS = [
  { key: "flash", display_name: "标准", description: "极速全能，秒杀日常任务", is_vl: true, is_reasoning: true, price_factor: 0.1, max_input_tokens: 200000 },
  { key: "pro", display_name: "高级", description: "性能均衡，擅长复杂任务", is_vl: true, is_reasoning: true, price_factor: 1, max_input_tokens: 400000 },
  { key: "qwen4-max", display_name: "Qwen4-Max", is_vl: true, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "qwen3.8-max-preview", display_name: "Qwen3.8-Max", is_vl: true, is_reasoning: true, price_factor: 1.8, max_input_tokens: 1000000 },
  { key: "qwen3.8-flash", display_name: "Qwen3.8-Flash", is_vl: true, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "minimax-m3.1-flash", display_name: "MiniMax-M3.1-Flash", is_vl: true, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "glm-5.4", display_name: "GLM-5.4", is_vl: false, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "ling-3.1-flash", display_name: "Ling-3.1-Flash", is_vl: false, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "deepseek-flash", display_name: "DeepSeek-V4.1-Flash", is_vl: true, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "deepseek-v4-pro", display_name: "Deepseek-V4-Pro", is_vl: false, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "glm-5.3", display_name: "GLM-5.3", is_vl: false, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "glm-5.3-flash", display_name: "GLM-5.3-Flash", is_vl: true, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "kimi-k3.1-pro", display_name: "Kimi-K3.1-Pro", is_vl: true, is_reasoning: true, max_input_tokens: 1000000 },
  { key: "step-5-preview", display_name: "Step-5-Preview", is_vl: true, is_reasoning: true, max_input_tokens: 1000000 },
];

const DEFAULT_SYSTEM_PROMPT = "You are QwenWork (qw), a helpful assistant. Use the instructions below and the tools available to you to assist the user.";
const EXPIRY_SKEW_MS = 60_000;
const REFRESH_LEAD_MS = 180_000;

function dataDir() {
  const d = process.env.MAGPIE_QWENWORK_AFFILIATE_DATA_DIR || "D:/MagpieData/qwenwork-affiliate";
  try { fs.mkdirSync(d, { recursive: true }); } catch {}
  return d;
}

// ---------------------------------------------------------------------------
// 时间与工具函数
// ---------------------------------------------------------------------------
// 次日北京时间 00:20 的 ISO 字符串（UTC+8）
function nextBeijing0020(nowMs = Date.now()) {
  const zone = 8 * 3600_000;
  const dayMs = 24 * 3600_000;
  const bj = nowMs + zone;
  const todayBjStart = Math.floor(bj / dayMs) * dayMs;
  let target = todayBjStart + 20 * 60_000; // 当日 00:20 BJ
  if (target <= bj) target += dayMs; // 已过则明天 00:20 BJ
  return new Date(target - zone).toISOString();
}
function atLeastOneHourUntil(nowMs = Date.now()) {
  return new Date(Math.max(nowMs + 3600_000, Date.parse(nextBeijing0020(nowMs)) < nowMs + 3600_000 ? nowMs + 3600_000 : Date.parse(nextBeijing0020(nowMs)))).toISOString();
}
function clipMsg(s) {
  return String(s ?? "").replace(/\s+/g, " ").trim().slice(0, 290);
}
function unwrap(v) {
  return v?.data && typeof v.data === "object" && !Array.isArray(v.data) ? v.data : (v && typeof v === "object" ? v : {});
}
function finiteNum(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}
function fmtNum(v) {
  const n = Number(v);
  return Number.isFinite(n) ? String(Math.round(n * 100) / 100) : "0";
}

function b64url(input) {
  return Buffer.from(input).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function makePkce() {
  const verifier = b64url(crypto.randomBytes(48));
  const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
  return { verifier, challenge };
}

async function fetchWithTimeout(url, init = {}, timeoutMs = 25_000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error("请求超时")), timeoutMs);
  try {
    if (init.signal) {
      if (init.signal.aborted) ctrl.abort(init.signal.reason);
      else init.signal.addEventListener("abort", () => ctrl.abort(init.signal.reason), { once: true });
    }
    return await globalThis.fetch(url, { ...init, signal: ctrl.signal, redirect: "manual" });
  } finally { clearTimeout(timer); }
}

// 客户端请求头（与 QwenWork 桌面客户端对齐，poll / refresh / account-context 都需要）
function qwenworkClientHeaders(extra = {}) {
  return {
    Accept: "application/json",
    "User-Agent": `qoderwork/${APP.version}`,
    "X-Request-Id": crypto.randomUUID(),
    "X-QwenWork-Version": APP.version,
    "X-QwenWork-Release-Version": APP.release,
    "X-QwenWork-Build": APP.release.split("-")[1],
    "X-QwenWork-Platform": process.platform,
    "X-QwenWork-Arch": process.arch,
    "X-QwenWork-Channel": "stable",
    "X-QwenWork-App-Mode": "standard",
    ...extra,
  };
}

// 账号业务身份：个人 "c" 或企业 "biz"
function accountIdentity(v) {
  const e = v?.data ?? v;
  if (!e || typeof e !== "object") return { identity: "c" };
  const u = e.user && typeof e.user === "object" ? { ...e, ...e.user } : e;
  const str = (o, keys) => {
    for (const k of keys) if (typeof o?.[k] === "string" && o[k]) return o[k];
    return null;
  };
  const org = u.organization && typeof u.organization === "object" ? u.organization : null;
  const isBiz = typeof u.is_biz === "boolean" ? u.is_biz : u.isBiz === true;
  const orgId = str(u, ["orgId", "organization_id", "organizationId"]) ?? str(org, ["org_id", "orgId", "id"]);
  const teamId = str(u, ["team_id", "teamId"]) ?? str(org, ["team_id", "teamId"]);
  if (isBiz && orgId && teamId) return { identity: "biz", teamId, orgId };
  return { identity: "c" };
}

// ---------------------------------------------------------------------------
// COSY 信封签名与 Encode=1 编解码（纯 Node crypto，无需 wasm、无需桌面端）
// ---------------------------------------------------------------------------
const ALPHABET = "_doRTgHZBKcGVjlvpC,@aFSx#DPuNJme&i*MzLOEn)sUrthbf%Y^w.(kIQyXqWA!";
function segmentEncode(bytes) {
  const out = Buffer.alloc(4 * Math.ceil(bytes.length / 3));
  let at = 0, acc = 0, nb = 0;
  for (const b of bytes) {
    acc = ((acc << 8) | b) & 0xffffff;
    nb += 8;
    while (nb >= 6) { nb -= 6; out[at++] = ALPHABET.charCodeAt((acc >> nb) & 63); }
  }
  if (nb > 0) out[at++] = ALPHABET.charCodeAt((acc << (6 - nb)) & 63);
  out.fill(36, at);
  return out.toString("ascii");
}
// 服务端客户端互换的是尾段与前段：编码为 [后1/3, 中1/3, 前1/3]
function swapTailHead(s) {
  const t = Math.floor(s.length / 3);
  return t ? s.slice(s.length - t) + s.slice(t, s.length - t) + s.slice(0, t) : s;
}
// 严格逆运算（当长度不能被 3 整除时，按编码时的段长精确逆推）
function unswapTailHead(s) {
  // 段序 [尾(t), 中(L-2t), 头(t)] 的首尾两段长度均为 t，因此 swapTailHead 自身即为其严格逆变换
  return swapTailHead(s);
}
function encodeBody(text) {
  return swapTailHead(segmentEncode(Buffer.from(text, "utf8")));
}
function decodeBody(wire) {
  const s = unswapTailHead(wire);
  const out = [];
  for (let g = 0; g + 4 <= s.length; g += 4) {
    const vals = [...s.slice(g, g + 4)].filter((c) => c !== "$").map((c) => ALPHABET.indexOf(c));
    if (vals.some((v) => v < 0)) throw new Error("不是 QwenWork 编码串");
    let x = 0;
    for (const v of vals) x = x * 64 + v;
    const n = Math.floor((6 * vals.length) / 8);
    for (let k = 0; k < n; k++) out.push(Math.floor(x / 2 ** (6 * vals.length - 8 * (k + 1))) & 255);
  }
  return Buffer.from(out).toString("utf8");
}
function looksEncoded(text) {
  const t = String(text || "").trim();
  if (!t || t.startsWith("{") || t.startsWith("[")) return false;
  for (const ch of t) if (ALPHABET.indexOf(ch) < 0 && ch !== "$") return false;
  return t.length % 4 === 0;
}

function userBlob(u) {
  const raw = JSON.stringify({ uid: u.uid, aid: "", name: u.name ?? "", email: u.email ?? "", security_oauth_token: u.access });
  const key = crypto.randomBytes(8).toString("hex"); // 16 字节 ASCII key，同时作 IV
  const c = crypto.createCipheriv("aes-128-cbc", Buffer.from(key, "utf8"), Buffer.from(key, "utf8"));
  const info = Buffer.concat([c.update(raw, "utf8"), c.final()]).toString("base64");
  const wrapped = crypto.publicEncrypt({ key: QWENWORK_RSA_KEY, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(key, "utf8")).toString("base64");
  return { info, key: wrapped };
}
function machineOS() {
  return `${({ x64: "x86_64", arm64: "aarch64" })[process.arch] ?? process.arch}_${process.platform}`;
}
function machineHostname() {
  const h = os.hostname();
  if (/^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$/.test(h)) return h.slice(0, 96);
  return "";
}

function cosyHeaders(url, u, wireBody, ts = Math.floor(Date.now() / 1000)) {
  if (!u?.machineId) throw new Error("QwenWork 账号缺少 machineId，请重新登录");
  const blob = userBlob(u);
  const payload = Buffer.from(JSON.stringify({ version: "v1", requestId: crypto.randomUUID(), info: blob.info, cosyVersion: COSY_VERSION, ideVersion: "" })).toString("base64");
  let pathName = new URL(url).pathname;
  if (pathName.startsWith("/algo")) pathName = pathName.slice(5);
  const sig = crypto.createHash("md5").update(`${payload}\n${blob.key}\n${ts}\n${wireBody}\n${pathName}`).digest("hex");
  const m = u.machineId;
  return {
    Accept: "application/json",
    "Accept-Encoding": "identity",
    "Content-Type": "application/json",
    Authorization: `Bearer COSY.${payload}.${sig}`,
    "Cosy-Business-Product": "qoder_work",
    "Cosy-Business-Type": "agent",
    "Cosy-ClientIp": m,
    "Cosy-ClientType": "6",
    "Cosy-Data-Policy": "disagree",
    "Cosy-Date": String(ts),
    "Cosy-Key": blob.key,
    "Cosy-MachineId": m,
    "Cosy-MachineToken": m,
    "Cosy-MachineType": "5",
    "Cosy-MachineOS": machineOS(),
    "Cosy-Scene": "qwork",
    "Cosy-User": String(u.uid || ""),
    "Cosy-Version": COSY_VERSION,
    "Login-Version": "v2",
  };
}

function chatHeadersClean(url, u, wireBody, modelEntry = {}) {
  const base = { ...qwenworkClientHeaders(), ...cosyHeaders(url, u, wireBody) };
  delete base["Cosy-ClientIp"];
  const host = machineHostname();
  if (host) base["Cosy-MachineHostname"] = host;
  return {
    ...base,
    Accept: "text/event-stream",
    "Cache-Control": "no-cache",
    "X-Model-Key": modelEntry.key,
    "X-Model-Source": modelEntry.source || "system",
  };
}

// ---------------------------------------------------------------------------
// 请求体构造（OpenAI chat -> QwenWork /algo agent_chat_generation）
// ---------------------------------------------------------------------------
function textOfContent(c) {
  if (typeof c === "string") return c;
  if (!Array.isArray(c)) return c == null ? "" : String(c);
  return c.map((p) => (typeof p === "string" ? p : p?.text || "")).filter(Boolean).join("\n");
}
function reasoningOf(m) {
  return typeof m?.reasoning_content === "string" ? m.reasoning_content : typeof m?.reasoning === "string" ? m.reasoning : "";
}
function contentBlocksOf(c) {
  if (typeof c === "string") return c.trim() ? [{ type: "text", text: c }] : [];
  if (!Array.isArray(c)) return [];
  const out = [];
  for (const p of c) {
    if (typeof p === "string") { if (p.trim()) out.push({ type: "text", text: p }); }
    else if (p?.type === "text" && p.text) out.push({ type: "text", text: String(p.text) });
    else if (p?.type === "image_url" && p.image_url?.url) {
      const m = String(p.image_url.url).match(/^data:([^;]+);base64,(.+)$/);
      if (m) out.push({ type: "image_url", image_url: { url: p.image_url.url } });
    }
  }
  return out;
}

function convertMessagesForGateway(msgs) {
  const out = [];
  let pendingUser = [];
  const flushUser = () => { if (pendingUser.length) { out.push({ role: "user", content: pendingUser }); pendingUser = []; } };
  for (const m of msgs || []) {
    const role = m.role || "user";
    if (role === "system" || role === "developer") continue;
    if (role === "tool") {
      pendingUser.push({ type: "text", text: `[工具执行结果 ${m.tool_call_id || m.name || ""}]\n${textOfContent(m.content)}` });
      continue;
    }
    if (role === "assistant") {
      flushUser();
      const blocks = contentBlocksOf(m.content).filter((b) => b.type === "text");
      const txt = blocks.map((b) => b.text).join("\n");
      const calls = Array.isArray(m.tool_calls) ? m.tool_calls : [];
      const think = reasoningOf(m);
      const msg = { role: "assistant", content: blocks.length ? blocks : [{ type: "text", text: txt || " " }] };
      if (think) msg.reasoning_content = think;
      if (calls.length) {
        msg.tool_calls = calls.map((c, idx) => ({
          id: c.id || `call_${crypto.randomBytes(6).toString("hex")}`,
          type: "function",
          function: { name: c.function?.name || "", arguments: typeof c.function?.arguments === "string" ? c.function.arguments : JSON.stringify(c.function?.arguments ?? {}) },
        }));
      }
      out.push(msg);
      continue;
    }
    pendingUser.push(...contentBlocksOf(m.content));
  }
  flushUser();
  if (!out.length) out.push({ role: "user", content: [{ type: "text", text: "你好" }] });
  return out;
}

function sessionIdOf(body, hostSession = "", accountKey = "") {
  // 无显式会话标识时每次请求使用全新随机 ID（本插件每次发送全量历史，新会话不影响上下文且彻底防并发会话串台），绝不用全局固定 "default"
  const explicit = hostSession || body?.prompt_cache_key || body?.user || body?.metadata?.session_id || "";
  const rawKey = explicit ? String(explicit) : ("req_" + crypto.randomUUID());
  const key = `${accountKey}|${rawKey}`;
  return crypto.createHash("sha256").update(`qwenwork-aff-session:v2:${key}`).digest("hex").slice(0, 32).replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

function buildGatewayBody(chat, modelEntry, hostSession = "", accountKey = "") {
  const given = (chat.messages || []).filter((x) => x.role === "system" || x.role === "developer").map((x) => textOfContent(x.content)).filter(Boolean).join("\n\n");
  let sysText = given ? `${DEFAULT_SYSTEM_PROMPT}\n\n${given}` : DEFAULT_SYSTEM_PROMPT;
  if (chat.tool_choice === "required") sysText += "\nYou must call an available function in this response.";
  const sys = { type: "text", text: sysText };
  const askedMax = Number(chat.max_completion_tokens || chat.max_tokens || 32000);
  const maxTokens = Math.max(256, Math.min(32768, askedMax));
  const thinking = chat.reasoning_effort !== "none" && modelEntry.is_reasoning !== false;
  const requestId = crypto.randomUUID();
  const sessionId = sessionIdOf(chat, hostSession, accountKey || String(chat?.model || ""));
  const taskId = crypto.createHash("sha256").update(sessionId).digest("hex").slice(0, 32);
  const body = {
    request_id: requestId,
    request_set_id: taskId,
    chat_record_id: requestId,
    session_id: sessionId,
    parameters: { enable_thinking: Boolean(thinking), max_tokens: maxTokens, context_length: Math.min(Number(modelEntry.max_input_tokens || 400000), 1000000) },
    business: {
      product: "qoder_work", version: COSY_VERSION, type: "agent",
      id: taskId, name: String(textOfContent((chat.messages || []).slice(-1)[0]?.content) || "chat").slice(0, 10),
      begin_at: Date.now(), stage: "start",
    },
    agent_id: "agent_common",
    task_id: "common",
    session_type: "qoder_work",
    model_config: {
      key: modelEntry.key,
      display_name: modelEntry.display_name || modelEntry.key,
      model: "",
      format: modelEntry.format || "openai",
      is_vl: Boolean(modelEntry.is_vl),
      is_reasoning: Boolean(modelEntry.is_reasoning) && thinking,
      api_key: "",
      url: "",
      source: modelEntry.source || "system",
      max_input_tokens: Number(modelEntry.max_input_tokens || 400000),
    },
    system: [sys],
    messages: [{ role: "system", content: [sys] }, ...convertMessagesForGateway(chat.messages || [])],
  };
  if (chat.tool_choice !== "none" && Array.isArray(chat.tools) && chat.tools.length) {
    body.tools = chat.tools.map((t) => {
      const fn = t.function || t;
      if (!fn?.name) return null;
      return { type: "function", function: { name: fn.name, description: fn.description ?? "", parameters: fn.parameters ?? { type: "object", properties: {} } } };
    }).filter(Boolean);
  }
  return body;
}

// ---------------------------------------------------------------------------
// 聊天响应解析：支持普通 COSY SSE 信封（data: {"statusCodeValue":200,"body":"..."}）与直接 OpenAI SSE
// ---------------------------------------------------------------------------
async function readSseFrames(bodyStream, onFrame, signal) {
  if (!bodyStream) return;
  const reader = bodyStream.getReader();
  const dec = new TextDecoder();
  let buf = "";
  const flush = () => {
    const sepRe = /\r?\n\r?\n/g;
    let last = 0, m;
    while ((m = sepRe.exec(buf)) !== null) {
      const frame = buf.slice(last, m.index);
      last = sepRe.lastIndex;
      onFrame(frame);
    }
    buf = buf.slice(last);
  };
  while (true) {
    if (signal?.aborted) { try { await reader.cancel(); } catch {} break; }
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    flush();
  }
  if (buf.trim()) onFrame(buf);
}

async function consumeGatewayResponseToChat(res, modelId, wantStream, usageHint = null) {
  const ct = String(res.headers.get("content-type") || "").toLowerCase();
  // 非 SSE 直接 JSON（错误或非流返回）
  if (!ct.includes("event-stream")) {
    const text = await res.text();
    if (!res.ok) {
      const isHtml = /<!doctype html|<html|captcha|aliyun/i.test(text);
      const e = new Error(`QwenWork 网关返回 HTTP ${res.status}: ${text.slice(0, 260)}`);
      e.status = res.status === 403 || (res.status === 401 && isHtml) ? 503 : res.status;
      e.expired = res.status === 401 && !isHtml;
      e.retryAfter = res.headers.get("retry-after") || (res.status === 429 ? "20" : undefined);
      throw e;
    }
    let j = null;
    try { j = JSON.parse(text); } catch {}
    if (j?.choices) {
      const u = normQwUsage(j.usage, usageHint?.estIn || 1);
      const jj = { ...j, model: modelId, usage: u };
      if (!wantStream) return jsonResp(200, jj);
      return singleChunkSse(jj, modelId);
    }
    // 可能是整个流一次性返回或包在 body 字段
    const inner = typeof j?.body === "string" ? j.body : text;
    let parsedInner = null;
    try { parsedInner = JSON.parse(inner); } catch {}
    if (parsedInner?.choices) {
      const u = normQwUsage(parsedInner.usage, usageHint?.estIn || 1);
      const pj = { ...parsedInner, model: modelId, usage: u };
      if (!wantStream) return jsonResp(200, pj);
      return singleChunkSse(pj, modelId);
    }
    return jsonResp(res.status || 502, { error: { message: "QwenWork 返回了无法识别的非流响应", detail: text.slice(0, 300) } });
  }

  // 收集 SSE 内层 OpenAI chunk（统一先合并为完整状态，再按需求决定实时转发或返回 JSON）
  // 为兼顾「真流式体验」与工具调用完整性，客户端 stream=true 时实时转发 text/reasoning/tool 增量。
  if (!wantStream) {
    const acc = await collectGatewayStream(res);
    if (acc.error) return errorResp(acc.status === 403 ? 503 : (acc.status || 502), acc.error, acc.status === 403 ? "kept" : (acc.signIn === "expired" ? "expired" : "kept"));
    return jsonResp(200, {
      id: `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`,
      object: "chat.completion", created: Math.floor(Date.now() / 1000), model: modelId,
      choices: [{ index: 0, message: { role: "assistant", content: acc.content || (acc.toolCalls.length ? null : ""), ...(acc.reasoning ? { reasoning_content: acc.reasoning } : {}), ...(acc.toolCalls.length ? { tool_calls: acc.toolCalls } : {}) }, finish_reason: acc.finishReason || "stop" }],
      usage: normQwUsage(acc.usage, usageHint?.estIn || 1, estTokens((acc.content || "") + (acc.reasoning || "") + JSON.stringify(acc.toolCalls || []))),
    });
  }
  return liveGatewayStreamToOpenAi(res, modelId, usageHint || {});
}

async function parseGatewayFrameData(frame) {
  const lines = frame.split(/\r?\n/).filter((l) => l.startsWith("data:"));
  if (!lines.length) return null;
  const payload = lines.map((l) => l.slice(5).trim()).join("\n").trim();
  if (!payload || payload === "[DONE]") return { done: true };
  let env = null;
  try { env = JSON.parse(payload); } catch { return null; }
  if (env?.statusCodeValue != null || env?.statusCode != null) {
    const sc = Number(env.statusCodeValue ?? env.statusCode);
    if (sc !== 200 && sc !== 0) return { error: env.body || `上游状态码 ${sc}`, status: sc >= 400 && sc < 600 ? sc : 502 };
    const inner = typeof env.body === "string" ? env.body.trim() : "";
    if (!inner || inner === "[DONE]") return { done: inner === "[DONE]" };
    let txt = inner;
    try {
      const j = JSON.parse(txt);
      return { chunk: j };
    } catch {
      // 可能内层做了 Encode=1
      if (looksEncoded(txt)) {
        try { return { chunk: JSON.parse(decodeBody(txt)) }; } catch {}
      }
      return null;
    }
  }
  return { chunk: env };
}

async function collectGatewayStream(res) {
  const out = { content: "", reasoning: "", toolCalls: [], finishReason: "stop", usage: null, error: null, status: 200, signIn: "kept" };
  const tcBySlot = new Map();
  await readSseFrames(res.body, (frame) => {
    const r = parseGatewayFrameSync(frame);
    if (!r) return;
    if (r.done) return;
    if (r.error) { out.error = r.error; out.status = r.status || 502; if (out.status === 401) out.signIn = "expired"; return; }
    const chunk = r.chunk;
    if (chunk?.usage) {
      const u0 = chunk.usage;
      if (Number(u0.prompt_tokens ?? u0.input_tokens ?? 0) > 0 || Number(u0.completion_tokens ?? u0.output_tokens ?? 0) > 0 || !out.usage) {
        out.usage = { prompt_tokens: Number(u0.prompt_tokens ?? u0.input_tokens ?? 0) || 0, completion_tokens: Number(u0.completion_tokens ?? u0.output_tokens ?? 0) || 0, total_tokens: Number(u0.total_tokens ?? 0) || 0, prompt_tokens_details: u0.prompt_tokens_details };
      }
    }
    if (!Array.isArray(chunk?.choices)) {
      if (chunk?.error || (chunk?.code != null && chunk?.message)) { out.error = String(chunk?.message || JSON.stringify(chunk).slice(0, 200)); out.status = 502; }
      return;
    }
    const c = chunk.choices[0] || {};
    const d = c.delta || {};
    if (d.content) out.content += d.content;
    if (d.reasoning_content) out.reasoning += d.reasoning_content;
    if (c.finish_reason) out.finishReason = c.finish_reason;

    for (const tc of d.tool_calls || []) {
      const idx = Number(tc.index ?? 0);
      // 同一 index 出现不同的新 id 表示新一次调用
      let slotKey = `i:${idx}`;
      if (tc.id && tcBySlot.has(slotKey) && tcBySlot.get(slotKey).id && tcBySlot.get(slotKey).id !== tc.id) {
        slotKey = `id:${tc.id}`;
      }
      const cur = tcBySlot.get(slotKey) || { id: tc.id || `call_${crypto.randomBytes(8).toString("hex")}`, type: "function", function: { name: "", arguments: "" } };
      if (tc.id) cur.id = tc.id;
      if (tc.function?.name) cur.function.name += tc.function.name;
      if (tc.function?.arguments) cur.function.arguments += tc.function.arguments;
      tcBySlot.set(slotKey, cur);
    }
    out.toolCalls = [...tcBySlot.values()];
  });
  return out;
}

// 同步解析帧（供 collect / live 共同复用）
function parseGatewayFrameSync(frame) {
  const lines = String(frame || "").split(/\r?\n/).filter((l) => l.startsWith("data:"));
  if (!lines.length) return null;
  const payload = lines.map((l) => l.slice(5).trim()).join("\n").trim();
  if (!payload) return null;
  if (payload === "[DONE]") return { done: true };
  let env;
  try { env = JSON.parse(payload); } catch { return null; }
  if (env && (env.statusCodeValue !== undefined || env.statusCode !== undefined || typeof env.body === "string")) {
    const sc = env.statusCodeValue ?? env.statusCode;
    if (sc !== undefined && Number(sc) !== 200 && Number(sc) !== 0) {
      return { error: String(env.body || `上游状态码 ${sc}`), status: Number(sc) >= 400 && Number(sc) < 600 ? Number(sc) : 502 };
    }
    if (typeof env.body === "string") {
      const inner = env.body.trim();
      if (!inner) return null;
      if (inner === "[DONE]") return { done: true };
      try { return { chunk: JSON.parse(inner) }; } catch {
        if (looksEncoded(inner)) {
          try { return { chunk: JSON.parse(decodeBody(inner)) }; } catch {}
        }
        return null;
      }
    }
  }
  return { chunk: env };
}

async function liveGatewayStreamToOpenAi(res, modelId, usageHint = {}) {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const id = `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`;
  const created = Math.floor(Date.now() / 1000);
  const base = { id, object: "chat.completion.chunk", created, model: modelId };
  const upstreamBody = res.body;

  const stream = new ReadableStream({
    async start(controller) {
      let closed = false;
      let sentRole = false;
      let finished = false;
      let finishReason = "stop";
      const emit = (obj) => { if (!closed) { try { controller.enqueue(enc.encode(`data: ${JSON.stringify(obj)}\n\n`)); } catch { closed = true; } } };
      let outChars = 0;
      let lastUsage = null;
      let sentRoleUsage = false;
      const estIn = Number(usageHint.estIn || 1) || 1;
      const emitFinalUsage = () => {
        const u = normQwUsage(lastUsage, estIn, Math.ceil(outChars / 3));
        emit({ ...base, choices: [], usage: u });
      };
      const finishAll = () => {
        if (closed || finished) return;
        finished = true;
        emit({ ...base, choices: [{ index: 0, delta: {}, finish_reason: finishReason }] });
        emitFinalUsage();
        try { controller.enqueue(enc.encode("data: [DONE]\n\n")); controller.close(); } catch {}
        closed = true;
      };
      const handleChunk = (chunk) => {
        if (!chunk || closed) return;
        if (chunk.usage) {
          const u0 = chunk.usage;
          const p0 = Number(u0.prompt_tokens ?? u0.input_tokens ?? 0) || 0;
          const c0 = Number(u0.completion_tokens ?? u0.output_tokens ?? 0) || 0;
          if ((p0 > 0 || c0 > 0) || !lastUsage) {
            lastUsage = { prompt_tokens: p0, completion_tokens: c0, total_tokens: Number(u0.total_tokens || (p0 + c0)), prompt_tokens_details: u0.prompt_tokens_details || u0.input_tokens_details };
          }
        }
        if (!Array.isArray(chunk.choices)) {
          if (chunk.error || (chunk.code != null && chunk.message)) {
            emit({ error: { message: String(chunk.message || chunk.error || "上游业务错误"), type: "api_error", code: chunk.code || 502 } });
            finishAll();
          }
          return;
        }
        const ch = chunk.choices[0] || {};
        const d = ch.delta || {};
        const delta = {};
        if (!sentRole) { delta.role = "assistant"; sentRole = true; }
        if (d.reasoning_content) { delta.reasoning_content = d.reasoning_content; outChars += d.reasoning_content.length; }
        if (d.content) { delta.content = d.content; outChars += d.content.length; }
        if (Array.isArray(d.tool_calls) && d.tool_calls.length) delta.tool_calls = d.tool_calls;
        if (Object.keys(delta).length) { const extra = !sentRoleUsage ? { usage: { prompt_tokens: estIn, completion_tokens: 0, total_tokens: estIn } } : {}; sentRoleUsage = true; emit({ ...base, choices: [{ index: 0, delta, finish_reason: null }], ...extra }); }
        if (ch.finish_reason) finishReason = ch.finish_reason === "tool_calls" ? "tool_calls" : ch.finish_reason;
      };

      try {
        if (!upstreamBody) { finishAll(); return; }
        const reader = upstreamBody.getReader();
        let buf = "";
        const processFrames = (finalFlush = false) => {
          const sepRe = /\r?\n\r?\n/g;
          let last = 0, m;
          while ((m = sepRe.exec(buf)) !== null) {
            const frame = buf.slice(last, m.index);
            last = sepRe.lastIndex;
            const r = parseGatewayFrameSync(frame);
            if (r?.error) { emit({ error: { message: String(r.error), type: "api_error" } }); finishReason = "stop"; finishAll(); return; }
            if (r?.done) { finishAll(); return; }
            if (r?.chunk) handleChunk(r.chunk);
          }
          buf = buf.slice(last);
          if (finalFlush && buf.trim()) {
            const r = parseGatewayFrameSync(buf);
            if (r?.chunk) handleChunk(r.chunk);
          }
        };
        while (!closed) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          processFrames(false);
        }
        if (!closed) processFrames(true);
        finishAll();
      } catch (e) {
        if (!closed) { try { controller.error(e); } catch {} closed = true; }
      }
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache", Connection: "keep-alive" },
  });
}

function singleChunkSse(j, modelId) {
  const enc = new TextEncoder();
  const msg = j.choices?.[0]?.message || { role: "assistant", content: "" };
  const base = { id: j.id || `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`, object: "chat.completion.chunk", created: Math.floor(Date.now() / 1000), model: modelId };
  const body = new ReadableStream({
    start(c) {
      c.enqueue(enc.encode(`data: ${JSON.stringify({ ...base, choices: [{ index: 0, delta: { role: "assistant" }, finish_reason: null }] })}\n\n`));
      c.enqueue(enc.encode(`data: ${JSON.stringify({ ...base, choices: [{ index: 0, delta: { content: msg.content || "", ...(msg.reasoning_content ? { reasoning_content: msg.reasoning_content } : {}), ...(msg.tool_calls ? { tool_calls: msg.tool_calls } : {}) }, finish_reason: null }] })}\n\n`));
      c.enqueue(enc.encode(`data: ${JSON.stringify({ ...base, choices: [{ index: 0, delta: {}, finish_reason: j.choices?.[0]?.finish_reason || 'stop' }] })}\n\n`));
      const u1 = normQwUsage(j.usage, 1);
      c.enqueue(enc.encode(`data: ${JSON.stringify({ ...base, choices: [], usage: u1 })}\n\n`));
      c.enqueue(enc.encode("data: [DONE]\n\n"));
      c.close();
    },
  });
  return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8" } });
}
function jsonResp(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8" } });
}
function errorResp(status, message, signIn) {
  return new Response(JSON.stringify({ error: { message: String(message).slice(0, 500), type: signIn === "expired" ? "authentication_error" : "api_error" } }), {
    status: status >= 400 && status < 600 ? status : 502,
    headers: { "Content-Type": "application/json; charset=utf-8", ...(signIn ? { "X-Magpie-Sign-In": signIn } : {}) },
  });
}

// ---------------------------------------------------------------------------
// Token 续期：POST /api/v1/deviceToken/refresh（轮换 RT 必须写回）
// ---------------------------------------------------------------------------
const inflightRefreshes = new Map();
function singleFlight(key, fn) {
  if (inflightRefreshes.has(key)) return inflightRefreshes.get(key);
  const p = Promise.resolve().then(fn).finally(() => inflightRefreshes.delete(key));
  inflightRefreshes.set(key, p);
  return p;
}

// 按 refresh_token 单飞续期；返回新凭证对象（RT 轮换原样返回）
async function refreshDeviceToken({ refreshToken, target = "c", teamId, machineId, deviceIdentity = {} }) {
  const rt = String(refreshToken || "").trim();
  if (!rt) throw Object.assign(new Error("缺少 refresh_token"), { status: 401, expired: true });
  return singleFlight(`qw-refresh:${rt}:${target}:${teamId || ""}`, async () => {
    const bodyObj = {
      refresh_token: rt,
      target: target || "c",
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
    };
    if (target === "biz" && teamId) bodyObj.team_id = teamId;
    let res;
    try {
      res = await fetchWithTimeout(`${GATEWAY}/api/v1/deviceToken/refresh`, {
        method: "POST",
        headers: qwenworkClientHeaders({ "Content-Type": "application/json", "Cache-Control": "no-cache" }),
        body: JSON.stringify(bodyObj),
      }, 25_000);
    } catch (e) {
      throw Object.assign(new Error(`续期网络错误: ${e?.message || e}`), { status: 502, expired: false });
    }
    const text = await res.text();
    let j = null;
    try { j = JSON.parse(text); } catch {}
    if (!res.ok || !(j?.token || j?.device_token)) {
      const err = new Error(`QwenWork token 续期失败 HTTP ${res.status}: ${j?.message || j?.errorMessage || text.slice(0, 160)}`);
      err.status = res.status || 502;
      // 400 INVALID_REFRESH_REQUEST 可能是请求结构问题，只有明确 refresh token 无效/过期或 401 才标 expired
      const code = String(j?.code || j?.errorCode || j?.error || "");
      err.expired = res.status === 401 || (res.status === 400 && /refresh.*(invalid|expired)|INVALID_TOKEN|EXPIRED_TOKEN|INVALID_GRANT/i.test(code)) || (res.status === 400 && /refresh_token.*(invalid|expired|过期|无效)/i.test(text));
      // 403 通常是风控/权限，不标过期
      if (res.status === 403 || res.status === 429 || res.status >= 500) err.expired = false;
      throw err;
    }
    const access = String(j.token || j.device_token);
    const nextRt = String(j.refresh_token || rt);
    let exp = Date.now() + Number(j.expires_in || 7200) * 1000;
    if (j.expires_at) { const t = Date.parse(j.expires_at); if (Number.isFinite(t)) exp = t; }
    const jwtExp = (() => { try { return JSON.parse(Buffer.from(access.split(".")[1], "base64url").toString("utf8"))?.exp * 1000; } catch { return null; } })();
    if (jwtExp && jwtExp > Date.now()) exp = jwtExp;
    return {
      access,
      refresh: nextRt,
      expires: exp - EXPIRY_SKEW_MS,
      deviceRefresh: nextRt,
      deviceToken: access,
      machineId: machineId || deviceIdentity.machineId || crypto.randomUUID(),
      deviceIdentity: { ...deviceIdentity, target, ...(teamId ? { teamId } : {}) },
    };
  });
}

// 由凭证对象续期并组装完整 auth 槽位对象
async function renewAuthObject(auth, overrideTarget) {
  const prevMeta = auth?.metadata || {};
  const target = overrideTarget || auth?.deviceIdentity?.target || prevMeta.identity || "c";
  const teamId = auth?.deviceIdentity?.teamId || prevMeta.teamId;
  const refreshed = await refreshDeviceToken({
    refreshToken: auth.refresh || auth.deviceRefresh || prevMeta.deviceRefresh,
    target, teamId,
    machineId: auth.machineId || prevMeta.machineId,
  });
  return {
    ...auth,
    type: "oauth",
    access: refreshed.access,
    refresh: refreshed.refresh,
    deviceRefresh: refreshed.refresh,
    deviceToken: refreshed.access,
    expires: refreshed.expires,
    machineId: auth.machineId || refreshed.machineId,
    deviceIdentity: refreshed.deviceIdentity,
    metadata: {
      ...prevMeta,
      machineId: auth.machineId || refreshed.machineId,
      identity: target,
      ...(teamId ? { teamId } : {}),
    },
  };
}

// 单飞缓存最近一次在请求内续期得到的新凭证（避免 RT 轮换后 getAuth 旧值拿不到新 token）
const latestRenewedByKey = new Map();
function credCacheKey(c) {
  return String(c?.uid || c?.accountId || c?.email || (c?.refresh || c?.access || "").slice(-20) || "default");
}

// 持久化续期后的凭证到宿主（只在当前账号 scope 内通过 client.auth.set({path:{id:PROVIDER_ID}, body}) 写回当前槽）
async function persistRenewedAuth(client, oldAuth, newAuth) {
  const key = credCacheKey(oldAuth);
  latestRenewedByKey.set(key, newAuth);
  if (latestRenewedByKey.size > 64) latestRenewedByKey.delete(latestRenewedByKey.keys().next().value);
  if (typeof client?.auth?.set === "function") {
    try {
      await client.auth.set({ path: { id: PROVIDER_ID }, body: newAuth });
      return true;
    } catch {}
  }
  return false;
}

// 获取可用于请求的有效凭证（必要时续期并写回宿主）
async function freshAuthForUse(getAuth, client, force = false) {
  const stored = await getAuth();
  if (!stored) throw Object.assign(new Error("QwenWork 账号未登录"), { status: 401, expired: true });
  // 若内存里有刚续期并因外部限制尚未写回的凭证，优先使用
  const mem = latestRenewedByKey.get(credCacheKey(stored));
  let cur = mem && mem.refresh !== stored.refresh ? mem : stored;
  // 若外部 getAuth 已经是更新后的 token，则以 getAuth 为准并清理旧缓存
  if (stored.refresh && cur.refresh !== stored.refresh && cur.refresh === mem?.refresh && stored.access !== mem.access) {
    // 外部已更新则采用外部
  }
  const exp = Number(cur.expires || 0);
  if (!force && cur.access && exp > Date.now() + 15_000) return cur;
  if (!cur.refresh) {
    if (cur.access) return cur;
    throw Object.assign(new Error("凭证已过期且无 refresh_token"), { status: 401, expired: true });
  }
  try {
    const next = await renewAuthObject(cur);
    await persistRenewedAuth(client, cur, next);
    return next;
  } catch (e) {
    if (e?.expired) throw Object.assign(new Error(e.message), { status: 401, expired: true });
    // 非过期续期失败时：若原 access 尚未过期，先沿用原 access 保底
    if (cur.access && exp > Date.now() + 15_000) return cur;
    throw e;
  }
}

// ---------------------------------------------------------------------------
// 账号上下文（account-context）与钱包（wallets）查询
// ---------------------------------------------------------------------------
async function fetchAccountContext(token) {
  const r = await fetchWithTimeout(ACCOUNT_CONTEXT_URL, {
    method: "GET", headers: qwenworkClientHeaders({ Authorization: `Bearer ${token}` }),
  }, 20_000);
  const text = await r.text();
  let j = null;
  try { j = JSON.parse(text); } catch {}
  if (r.status === 401) return { ok: false, status: 401, json: j, text, unauthorized: true };
  return { ok: r.ok, status: r.status, json: j || {}, text, unauthorized: false };
}

async function fetchWallets(token) {
  const r = await fetchWithTimeout(WALLETS_URL, {
    method: "GET", headers: qwenworkClientHeaders({ Authorization: `Bearer ${token}` }),
  }, 15_000);
  if (!r.ok) return { ok: false, status: r.status, json: null };
  const j = await r.json().catch(() => null);
  return { ok: Boolean(j), status: r.status, json: j };
}

// 解析额度与套餐用于 usage 展示
function parseUsagePayload(ctxJson, walletJson, balanceJson) {
  let out;
  const ctx = unwrap(ctxJson);
  const user = ctx.user || {};
  const plan = ctx.plan || {};
  const q = ctx.quota || {};
  const w = walletJson ? unwrap(walletJson) : {};
  const isPersonal = !(user.is_biz === true || user.isBiz === true) || plan.is_personal_version === true || targetIsPersonal(user, plan);

  const rawPlanName = plan.name ? String(plan.name).trim() : "";
  out = { plan: rawPlanName && !/free/i.test(rawPlanName) ? rawPlanName : (rawPlanName ? "个人免费版" : (isPersonal ? "个人免费版" : "企业版")) };
  if (plan.next_refresh_date || plan.next_due_date) {
    const t = Date.parse(plan.next_refresh_date || plan.next_due_date);
    if (Number.isFinite(t)) out.until = new Date(t).toISOString();
  }
  out.renew = "off";
  const total = finiteNum(q.total);
  const remaining = finiteNum(q.remaining);
  const used = finiteNum(q.used) ?? (total !== undefined && remaining !== undefined ? total - remaining : undefined);
  const windows = [];

  // 钱包三桶：daily_credits / monthly_credits / longterm_credits
  const pools = [];
  const poolInfo = [];
  let monthlyBal, dailyBal, longBal;
  for (const [k, label] of [["monthly_credits", "月度积分"], ["daily_credits", "每日积分"], ["longterm_credits", "长期积分"]]) {
    const p = w?.[k];
    const bal = p && typeof p === "object" ? finiteNum(p.total_balance ?? p.totalBalance) : undefined;
    if (bal !== undefined) {
      const rounded = Math.round(bal * 100) / 100;
      pools.push(`${label} ${fmtNum(rounded)}`);
      poolInfo.push({ label, balance: bal });
      if (k === "monthly_credits") monthlyBal = rounded;
      if (k === "daily_credits") dailyBal = rounded;
      if (k === "longterm_credits") longBal = rounded;
      // 只展示有实际额度的桶（每日积分 0 时也展示，方便用户看到每日规则）；长期积分 0 时不占行
      if (label !== "长期积分" || bal > 0) {
        windows.push({ name: label, used: null, balance: bal, unit: "积分", display: `剩余 ${fmtNum(rounded)} 积分` });
      }
    }
  }

  // 简洁的 balance：优先月度额度，其次月度+每日摘要，避免再塞一长串括号
  const totalLeft = remaining !== undefined ? Math.round(remaining * 100) / 100 : undefined;
  if (monthlyBal !== undefined && monthlyBal > 0 && (dailyBal === undefined || dailyBal === 0)) {
    out.balance = `剩余 ${fmtNum(monthlyBal)} 积分（月度额度）`;
  } else if (monthlyBal !== undefined && dailyBal !== undefined) {
    out.balance = `剩余 ${fmtNum(Math.round((monthlyBal + dailyBal) * 100) / 100)} 积分（月度 ${fmtNum(monthlyBal)} · 每日 ${fmtNum(dailyBal)}）`;
  } else if (totalLeft !== undefined) {
    out.balance = `剩余 ${fmtNum(totalLeft)} 积分`;
  }

  const activeList = w?.active_wallets?.wallets;
  if (Array.isArray(activeList) && poolInfo.length) {
    let soonest = 0, soonestBal = 0;
    for (const item of activeList) {
      const b = finiteNum(item?.balance);
      if (!(b > 0)) continue;
      const t = Date.parse(item?.valid_to ?? item?.validTo ?? "");
      // valid_to 是上游给的绝对到期时间戳（如 2027-01-01T00:00:00+08:00，即当日 24:00 边界），按北京时间原样表述，不写「N 小时后重置」
      if (Number.isFinite(t) && t > Date.now() && (!soonest || t < soonest)) { soonest = t; soonestBal = b; }
    }
    if (soonest) {
      const bj = new Date(soonest + 8 * 3600_000);
      const md = `${String(bj.getUTCMonth() + 1).padStart(2, "0")}-${String(bj.getUTCDate()).padStart(2, "0")}`;
      const hhmm = `${String(bj.getUTCHours()).padStart(2, "0")}:${String(bj.getUTCMinutes()).padStart(2, "0")}`;
      const nowBj = new Date(Date.now() + 8 * 3600_000);
      const isToday = bj.getUTCFullYear() === nowBj.getUTCFullYear() && bj.getUTCMonth() === nowBj.getUTCMonth() && bj.getUTCDate() === nowBj.getUTCDate();
      const whenText = (hhmm === "00:00" ? (isToday ? "今日 24:00" : `${md} 24:00`) : `${isToday ? "今日" : md} ${hhmm}（北京）`);
      windows.push({ name: "额度到期提醒", used: null, display: `最近一批 ${fmtNum(Math.round(soonestBal * 100) / 100)} 积分将于${whenText}到期`, resetsAt: new Date(soonest).toISOString() });
    }
  }

  // 无钱包桶数据时才用 quota / balance 兜底展示
  if (!windows.length && total !== undefined && total > 0 && used !== undefined) {
    const left = Math.max(0, Math.round((total - used) * 100) / 100);
    windows.push({ name: "套餐额度", used: Math.min(100, (100 * used) / total), display: `剩余 ${fmtNum(left)} / 共 ${fmtNum(total)} 积分`, unit: "积分" });
    if (!out.balance) out.balance = `剩余 ${fmtNum(left)} 积分`;
  }

  const balObj = balanceJson ? unwrap(balanceJson) : null;
  if (!out.balance && balObj && finiteNum(balObj.balance) !== undefined) {
    out.balance = `剩余 ${fmtNum(balObj.balance)} 积分`;
  }
  if (!windows.length && out.balance) windows.push({ name: "可用额度", used: null, display: out.balance, unit: "积分" });
  out.windows = windows;
  out._meta = { isPersonal, identity: isPersonal ? "c" : "biz", pools: poolInfo, remaining: remaining ?? null };
  return out;
}
function targetIsPersonal(user, plan) {
  if (plan.is_personal_version === true) return true;
  return !(user.is_biz === true || user.isBiz === true);
}

async function handleUsage(getAuth, client) {
  try {
    const cred = await freshAuthForUse(getAuth, client, false);
    let ctx = await fetchAccountContext(cred.access);
    if (ctx.unauthorized) {
      const next = await renewAuthObject(cred);
      await persistRenewedAuth(client, cred, next);
      ctx = await fetchAccountContext(next.access);
    }
    if (ctx.status === 401) return { error: "QwenWork 登录已失效（401），请重新登录", signIn: "expired", windows: [] };
    if (!ctx.ok) return { error: `读取额度失败 HTTP ${ctx.status}`, signIn: "kept", windows: [] };
    const u0 = unwrap(ctx.json)?.user || {};
    const isBiz = u0.is_biz === true || u0.isBiz === true;
    const walletP = !isBiz ? fetchWallets(cred.access) : Promise.resolve(null);
    const balP = !isBiz ? fetchWithTimeout(BALANCE_URL, { headers: qwenworkClientHeaders({ Authorization: `Bearer ${cred.access}` }) }, 12_000).then((r) => r.ok ? r.json() : null).catch(() => null) : Promise.resolve(null);
    const [walletR, balR] = await Promise.all([walletP, balP]);
    const out = parseUsagePayload(ctx.json, walletR?.ok ? walletR.json : null, balR);
    delete out._meta;
    // Clean Chinese label — never surface synthesized `phone_<uuid>@phone.local` or long UUIDs.
    const rawUser = [u0.email, u0.username, cred.email, u0.name, cred.name, cred.accountId].find(
      (v) => typeof v === "string" && v.trim() && !/@phone\.local$/i.test(v) && !/^phone_[0-9a-f-]{20,}/i.test(v) && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-/i.test(v),
    );
    const uidStr = String(cred.uid || u0.id || "").replace(/-/g, "");
    const shortUid = uidStr.length >= 4 && /^[0-9a-f]+$/i.test(uidStr) ? uidStr.slice(-4).toLowerCase() : "";
    out.user = `千问办公账号${shortUid ? ` (${shortUid})` : ""}`;
    out.signIn = "kept";
    return out;
  } catch (e) {
    return { error: String(e?.message || e), signIn: e?.expired ? "expired" : "kept", windows: [] };
  }
}

// ---------------------------------------------------------------------------
// 确认型「个人基础版积分」签到（checkin）
// 核心事实（已由白名单源码与网关实测交叉证实）：
//  - QwenWork 国内 prod 网关的每日/月度个人基础版积分由服务端按周期自动发放到 wallets.daily_credits /
//    monthly_credits 与 account-context.quota，没有像 Qoder 那样的 /sash/api/v1/me/campaigns 签到端点。
//  - 客户端文案里的「签到」按钮对应 POST /api/v1/adapter/user/daily-credit-notice/claim（无 body），
//    该路由在 prod 主栈历史上返回 404（无此路由）。因此：
//    1. 绝不无验证硬调报错接口：先做 account-context + wallets 只读预查；
//    2. 确认身份为个人基础版（非企业/共享身份）且积分桶/额度已自动发放或仍有余额 -> 返回 done（或 detected 增量 claimed）；
//    3. 对 daily-credit-notice/claim 的确认型调用只做一次幂等确认（带本地状态去重：同批次已确认过不再重复 POST）；
//       若返回 404 -> 视为该网关无领取端点（积分由服务端自动发放），按已确认自动发放处理，绝不挂假签到刷次数；
//    4. 所有非过期分支均带 until（默认次日北京时间 00:20；429/限流按 Retry-After 至少 1 小时）+ signIn:"kept"。
// ---------------------------------------------------------------------------
const checkinStateCache = new Map();
function checkinStateFile() {
  return path.join(dataDir(), "checkin-confirm-state.json");
}
function loadCheckinState(key) {
  if (checkinStateCache.has(key)) return checkinStateCache.get(key);
  try {
    const all = JSON.parse(fs.readFileSync(checkinStateFile(), "utf8"));
    const v = all[key] || {};
    checkinStateCache.set(key, v);
    return v;
  } catch { return {}; }
}
function saveCheckinState(key, patch) {
  const next = { ...loadCheckinState(key), ...patch };
  checkinStateCache.set(key, next);
  try {
    const f = checkinStateFile();
    let all = {};
    try { all = JSON.parse(fs.readFileSync(f, "utf8")); } catch {}
    all[key] = next;
    const tmp = `${f}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(all, null, 2), { mode: 0o600 });
    try { fs.renameSync(tmp, f); } catch { try { fs.writeFileSync(f, JSON.stringify(all, null, 2), { mode: 0o600 }); } catch {} }
  } catch {}
  return next;
}

function bjDateLabel(nowMs = Date.now()) {
  return new Date(nowMs + 8 * 3600_000).toISOString().slice(0, 10);
}

async function handleCheckin(getAuth, client) {
  const nextMorning = nextBeijing0020();
  const stateKeyFor = (cred) => {
    const id = cred?.uid || cred?.accountId || cred?.email;
    if (id) return String(id);
    return "h:" + crypto.createHash("sha256").update(String(cred?.access || cred?.refresh || "none")).digest("hex").slice(0, 16);
  };
  try {
    const cred = await freshAuthForUse(getAuth, client, false);
    const sKey = stateKeyFor(cred);
    const st = loadCheckinState(sKey);
    const todayBj = bjDateLabel();

    // 第一步：只读预查账号套餐与钱包状态
    let ctx = await fetchAccountContext(cred.access);
    if (ctx.status === 401) {
      try {
        const next = await renewAuthObject(cred);
        await persistRenewedAuth(client, cred, next);
        ctx = await fetchAccountContext(next.access);
      } catch (e) {
        if (e?.expired) return { outcome: "failed", message: clipMsg("登录凭证已失效，请重新登录"), until: nextMorning, signIn: "expired" };
        return { outcome: "failed", message: clipMsg(`续期暂未完成：${e?.message || e}`), until: atLeastOneHourUntil(), signIn: "kept" };
      }
    }
    if (ctx.status === 401) {
      return { outcome: "failed", message: "登录凭证已被上游拒绝（401），请重新登录千问办公", until: nextMorning, signIn: "expired" };
    }
    if (ctx.status === 429) {
      const retryAfter = Number(ctxRetryHeader(ctx)) || 0;
      return { outcome: "failed", message: "预查额度触发上游限流（429），至少 1 小时后再确认", until: new Date(Date.now() + Math.max(3600_000, retryAfter * 1000)).toISOString(), signIn: "kept" };
    }
    if (!ctx.ok) {
      return { outcome: "failed", message: clipMsg(`预查账号状态 HTTP ${ctx.status}（未执行领取，稍后重试）`), until: nextMorning, signIn: "kept" };
    }

    const ctxData = unwrap(ctx.json);
    const user = ctxData.user || {};
    const plan = ctxData.plan || {};
    const isBiz = (user.is_biz === true || user.isBiz === true) && plan.is_personal_version !== true;

    // 非个人身份（企业共享身份）不冒充个人签到，如实返回 ineligible 并给出次日重查时间
    if (isBiz) {
      return {
        outcome: "ineligible",
        message: clipMsg("当前登录为千问办公企业/组织共享身份，个人基础版积分仅对个人身份发放（今日无需签到）"),
        until: nextMorning,
        signIn: "kept",
      };
    }

    const walletR = await fetchWallets(cred.access);
    const w = walletR.ok ? unwrap(walletR.json) : {};
    const dailyBal = finiteNum(w?.daily_credits?.total_balance ?? w?.daily_credits?.totalBalance);
    const monthlyBal = finiteNum(w?.monthly_credits?.total_balance ?? w?.monthly_credits?.totalBalance);
    const qRemaining = finiteNum(ctxData?.quota?.remaining);

    // 第二步：今天已经确认过的直接返回 done（本地幂等保护，绝不重复写请求）
    if (st.confirmedDay === todayBj) {
      return {
        outcome: "done",
        message: clipMsg(`今日个人基础版积分已确认生效${st.detail ? "（" + st.detail + "）" : ""}`),
        until: st.until && Date.parse(st.until) > Date.now() ? st.until : nextMorning,
        signIn: "kept",
      };
    }

    // 第三步：检查服务端是否已自动发放个人基础版积分（daily_credits > 0 或套餐有余额）
    const hasPersonalCredits = (dailyBal !== undefined && dailyBal > 0) || (monthlyBal !== undefined && monthlyBal > 0) || (qRemaining !== undefined && qRemaining > 0);

    // 第四步：尝试一次幂等的「今日积分通知确认」接口（仅当该网关支持时；404 视为无此端点，积分由服务端自动发放）
    let claimNote = "";
    let claimedCredit = 0;
    let didClaimNow = false;
    if (st.lastClaimProbeDay !== todayBj) {
      saveCheckinState(sKey, { lastClaimProbeDay: todayBj }); // 先落标记，防并发/崩溃重复请求
      let cr = null;
      try {
        // 注意：该接口官方客户端定义「不接受 body/query」，POST 无 body
        cr = await fetchWithTimeout(`${GATEWAY}${DAILY_CREDIT_CLAIM_PATH}`, {
          method: "POST",
          headers: qwenworkClientHeaders({ Authorization: `Bearer ${cred.access}` }),
        }, 12_000);
      } catch (e) {
        claimNote = `确认接口网络异常(${e?.message || e})`;
        if (!hasPersonalCredits) {
          return { outcome: "failed", message: clipMsg(`确认个人积分网络异常：${e?.message || e}`), until: nextMorning, signIn: "kept" };
        }
      }
      if (cr) {
        const ct = await cr.text().catch(() => "");
        let cj = null;
        try { cj = JSON.parse(ct); } catch {}
        if (cr.status === 429) {
          const ra = Number(cr.headers.get("retry-after")) || 0;
          const untilMs = Math.max(Date.now() + 3600_000, Date.now() + ra * 1000);
          return { outcome: "failed", message: clipMsg("确认积分接口限流（429），至少 1 小时后重试"), until: new Date(untilMs).toISOString(), signIn: "kept" };
        }
        if (cr.status === 404) {
          claimNote = "该网关无手动领取端点（积分由服务端自动发放）";
        } else if (cr.status === 401) {
          return { outcome: "failed", message: "确认时凭证失效（401），请重新登录", until: nextMorning, signIn: "expired" };
        } else if (cr.status === 403) {
          claimNote = "确认端点无权限/活动未开放（403），按自动发放核实";
        } else if (cr.status === 400) {
          claimNote = "确认端点返回业务拒绝（400，可能今日无需确认），按自动发放核实";
        } else if (cr.status >= 500) {
          claimNote = `确认端点服务异常（HTTP ${cr.status}）`;
          if (!hasPersonalCredits) {
            return { outcome: "failed", message: clipMsg(`确认个人积分服务暂不可用（HTTP ${cr.status}），退避至少 1 小时`), until: atLeastOneHourUntil(), signIn: "kept" };
          }
        } else if (cr.ok && (cj?.code === "ok" || cj?.success !== false)) {
          // 从响应中提取实际发放额度
          const d = cj?.data || cj?.result || cj || {};
          const amt = finiteNum(d.credits ?? d.credit ?? d.amount ?? d.reward ?? d.daily_credit);
          if (amt && amt > 0) {
            claimedCredit = amt;
            didClaimNow = true;
            claimNote = `确认个人基础版积分 +${fmtNum(amt)} credits`;
          } else {
            claimNote = "确认接口返回成功";
          }
        } else if (/already|已领|重复|already_claimed/i.test(`${ct} ${cj?.message || ""}`)) {
          claimNote = "今日积分此前已确认领取";
        } else {
          claimNote = `确认端点未确认（HTTP ${cr.status}），按服务端自动发放核实`;
        }
      }
    }

    // 第五步：确认后回查一次账户积分/钱包状态（领后回查）
    const afterW = await fetchWallets(cred.access);
    const aw = afterW.ok ? unwrap(afterW.json) : w;
    const afterDaily = finiteNum(aw?.daily_credits?.total_balance ?? aw?.daily_credits?.totalBalance);
    const afterMonthly = finiteNum(aw?.monthly_credits?.total_balance ?? aw?.monthly_credits?.totalBalance);
    const detailParts = [];
    if (afterDaily !== undefined) detailParts.push(`每日积分 ${fmtNum(afterDaily)}`);
    if (afterMonthly !== undefined) detailParts.push(`月度积分 ${fmtNum(afterMonthly)}`);
    if (claimNote) detailParts.push(claimNote);
    const detail = detailParts.join(" · ");

    saveCheckinState(sKey, { confirmedDay: todayBj, detail, until: nextMorning, at: new Date().toISOString() });

    if (didClaimNow) {
      return { outcome: "claimed", credit: claimedCredit, message: clipMsg(`确认领取成功：${detail}`), until: nextMorning, signIn: "kept" };
    }
    if (hasPersonalCredits || (afterDaily !== undefined && afterDaily >= 0) || (afterMonthly !== undefined && afterMonthly >= 0)) {
      return { outcome: "done", message: clipMsg(`个人基础版积分已由服务端自动发放并确认（无需手动领取）：${detail}`), until: nextMorning, signIn: "kept" };
    }
    return { outcome: "done", message: clipMsg(`已完成个人身份额度状态确认：${detail || "账号正常"}`), until: nextMorning, signIn: "kept" };
  } catch (e) {
    // 任何意外异常：非 expired 一律带 until + signIn:"kept"，绝不半小时连刷
    return { outcome: "failed", message: clipMsg(`签到确认异常：${e?.message || e}`), until: nextBeijing0020(), signIn: e?.expired ? "expired" : "kept" };
  }
}
function ctxRetryHeader() { return ""; }

// ---------------------------------------------------------------------------
// 模型列表：优先 /algo/api/v2/model/list（COSY 签名）+ /api/desktop/chat-modes 合并，失败回退 14 静态模型
// ---------------------------------------------------------------------------
function configModelFromEntry(e) {
  // price_factor comes from the upstream model listing (never invented).
  // Promotion active with before_promotion_price_factor > discount_factor shows rateWas.
  const pf = Number(e.price_factor ?? e.priceFactor);
  const promo = e.promotion ?? e.prommotion;
  const before = Number(promo?.before_promotion_price_factor ?? promo?.beforePromotionPriceFactor ?? e.original_price_factor);
  const rate = Number.isFinite(pf) && pf >= 0 ? pf : 0;
  let rateWas = Number.isFinite(before) && before > rate ? before : 0;
  if (promo?.active === true && rate > 0 && before > 0 && before < rate) rateWas = 0;
  return {
    id: e.key,
    name: e.display_name || e.i18n?.display_name || e.name || e.key,
    family: "qwenwork",
    release_date: "2026-01-01",
    attachment: e.is_vl !== false,
    reasoning: Boolean(e.is_reasoning),
    temperature: true,
    tool_call: true,
    limit: { context: Number(e.max_input_tokens || e.context_window || 400000), output: 32768 },
    cost: { input: 0, output: 0 },
    modalities: { input: e.is_vl === false ? ["text"] : ["text", "image"], output: ["text"] },
    rate,
    ...(rateWas > 0 ? { rateWas } : {}),
    options: {},
    headers: {},
  };
}

async function fetchLiveModelCatalog(cred) {
  // 1. COSY 签名 GET /algo/api/v2/model/list?Encode=1
  try {
    const h = { ...cosyHeaders(MODEL_LIST_URL, cred, ""), ...qwenworkClientHeaders() };
    // 确保签名头不被 qwenworkClientHeaders 覆盖
    const ch = cosyHeaders(MODEL_LIST_URL, cred, "");
    h.Authorization = ch.Authorization; h["Cosy-Key"] = ch["Cosy-Key"]; h["Cosy-Date"] = ch["Cosy-Date"];
    const r = await fetchWithTimeout(MODEL_LIST_URL, { headers: h }, 15_000);
    if (r.ok) {
      const j = await r.json().catch(() => null);
      const data = unwrap(j);
      const list = Array.isArray(data.qwork) ? data.qwork : Array.isArray(j?.qwork) ? j.qwork : [];
      const filtered = list.filter((m) => m && m.key && m.enable !== false && m.frontier !== false).map((m) => ({
        ...m,
        key: String(m.key),
        display_name: m.display_name || m.i18n?.display_name || m.name || m.key,
        max_input_tokens: Number(m.max_input_tokens || m.context_window || 400000),
        source: m.source || "system",
      }));
      if (filtered.length) return filtered;
    }
  } catch {}

  // 2. GET /api/desktop/chat-modes（普通 Bearer 即可）
  try {
    const r = await fetchWithTimeout(CHAT_MODES_URL, {
      headers: qwenworkClientHeaders({ Authorization: `Bearer ${cred.access}` }),
    }, 12_000);
    if (r.ok) {
      const j = await r.json().catch(() => null);
      const cat = Array.isArray(j?.catalog) ? j.catalog : Array.isArray(j?.data?.catalog) ? j.data.catalog : [];
      const items = cat.filter((m) => m?.key).map((m) => ({
        key: String(m.key), display_name: m.display_name || m.name || m.key,
        is_vl: m.is_vl !== false, is_reasoning: m.is_reasoning !== false,
        max_input_tokens: Number(m.max_input_tokens || 400000), source: "system",
      }));
      if (items.length) return items;
    }
  } catch {}
  return STATIC_MODELS;
}

function findModelEntry(catalog, modelId) {
  const id = String(modelId || "flash").trim();
  const bare = id.startsWith("qwenwork-affiliate/") ? id.slice("qwenwork-affiliate/".length) : id;
  return catalog.find((m) => m.key === bare) || STATIC_MODELS.find((m) => m.key === bare) || {
    key: bare, display_name: bare, is_vl: true, is_reasoning: true, max_input_tokens: 400000, source: "system",
  };
}

// ---------------------------------------------------------------------------
// 聊天：主走 COSY 签名官方网关，若 401/签名类 403 则自动降级 MaaS（/api/desktop-sessions 换 sk-mm 票后直连标准 OpenAI）
// ---------------------------------------------------------------------------
async function mintMaaSCredential(cred) {
  const r = await fetchWithTimeout(DEVICE_SESSIONS_URL, {
    method: "POST",
    headers: qwenworkClientHeaders({ Authorization: `Bearer ${cred.access}`, "Content-Type": "application/json" }),
    body: "{}",
  }, 20_000);
  if (!r.ok) {
    const e = new Error(`创建 MaaS 会话失败 HTTP ${r.status}`);
    e.status = r.status;
    throw e;
  }
  const j = await r.json();
  const tok = j.access_token || j.data?.access_token;
  const base = j.base_url || j.data?.base_url || GATEWAY;
  if (!tok) throw new Error("MaaS 会话响应缺少 access_token");
  const exp = j.expires_at_ms || j.data?.expires_at_ms || (Date.now() + Number(j.ttl_ms || 7200000));
  return { token: String(tok), baseUrl: String(base).replace(/\/+$/, ""), expires: Number(exp) };
}
const maasCache = new Map(); // uid -> {token, baseUrl, expires}

async function chatViaMaas(cred, body) {
  const key = String(cred.uid || cred.access.slice(-16));
  let m = maasCache.get(key);
  if (!m || m.expires <= Date.now() + 60_000) {
    m = await mintMaaSCredential(cred);
    maasCache.set(key, m);
  }
  // MaaS base_url 可能带 /v1 后缀也可能不带，做兼容
  const endpoint = m.baseUrl.endsWith("/v1") ? `${m.baseUrl}/chat/completions` : `${m.baseUrl}/v1/chat/completions`;
  const payload = { ...body, stream: body.stream === true };
  return fetchWithTimeout(endpoint, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${m.token}`,
      "Content-Type": "application/json",
      Accept: body.stream ? "text/event-stream" : "application/json",
      "Accept-Encoding": "identity",
    },
    body: JSON.stringify(payload),
  }, 180_000);
}

function estTokens(text) {
  const s = String(text || "");
  if (!s) return 0;
  let cjk = 0, other = 0;
  for (const ch of s) {
    if (ch.codePointAt(0) >= 0x2e80) cjk++;
    else other++;
  }
  return Math.max(1, Math.ceil(cjk + other / 4));
}
function estPromptTokensOfBody(body, plain) {
  const parts = [];
  for (const m of (body?.messages || [])) {
    parts.push(textOfContent(m?.content));
    if (Array.isArray(m?.tool_calls)) parts.push(JSON.stringify(m.tool_calls));
  }
  if (body?.system) parts.push(typeof body.system === "string" ? body.system : JSON.stringify(body.system));
  if (plain?.system) parts.push(JSON.stringify(plain.system));
  if (Array.isArray(body?.tools) && body.tools.length) parts.push(JSON.stringify(body.tools));
  return Math.max(1, estTokens(parts.join("\n")));
}
function normQwUsage(raw, estIn, estOut = 1) {
  const u = raw && typeof raw === "object" ? raw : {};
  let pt = Number(u.prompt_tokens ?? u.input_tokens ?? 0) || 0;
  let ct = Number(u.completion_tokens ?? u.output_tokens ?? 0) || 0;
  const cr = Number(u.prompt_tokens_details?.cached_tokens ?? u.cached_tokens ?? 0) || 0;
  if (pt <= 0) pt = Math.max(1, estIn);
  if (ct <= 0) ct = Math.max(1, estOut);
  return { prompt_tokens: pt, completion_tokens: ct, total_tokens: pt + ct, prompt_tokens_details: { cached_tokens: cr } };
}

async function handleChat(getAuth, client, body, signal, hostSession = "") {
  if (!body || !Array.isArray(body.messages) || !body.messages.length) {
    return errorResp(400, "messages 不能为空");
  }
  let cred;
  try { cred = await freshAuthForUse(getAuth, client, false); }
  catch (e) { return errorResp(e?.status || 401, e?.message || e, e?.expired ? "expired" : "kept"); }

  const catalog = STATIC_MODELS;
  const cleanModelName = String(body.model || "flash").replace(/\[1m\]$/i, "");
  const modelEntry = findModelEntry(catalog, cleanModelName);
  const modelId = cleanModelName;
  const plain = buildGatewayBody({ ...body, model: modelEntry.key }, modelEntry, hostSession, String(cred?.uid || (cred?.access || "").slice(-16) || "acct"));
  const wireBody = encodeBody(JSON.stringify(plain));

  const doCosyCall = (c) => fetchWithTimeout(CHAT_URL, {
    method: "POST",
    headers: chatHeadersClean(CHAT_URL, c, wireBody, modelEntry),
    body: wireBody,
    signal,
  }, 180_000);

  try {
    let res = await doCosyCall(cred);
    // 401：强制续期并重签重试一次
    if (res.status === 401) {
      try { await res.text(); } catch {}
      try {
        cred = await freshAuthForUse(getAuth, client, true);
        res = await doCosyCall(cred);
      } catch (e) {
        if (e?.expired || e?.status === 401) return errorResp(401, e?.message || "QwenWork 登录已过期", "expired");
      }
    }
    if (res.status === 403) {
      const t = await res.clone().text().catch(() => "");
      // 若网关提示身份或签名问题，尝试 MaaS 通道兜底（MaaS 走标准 Bearer，不依赖 COSY）
      if (/identity|sign|token|forbidden/i.test(t)) {
        try { await res.text(); } catch {}
        const mres = await chatViaMaas(cred, { ...body, model: modelEntry.key });
        return mres.ok ? passthroughMaasResponse(mres, modelId) : errorResp(mres.status || 502, await mres.text(), "kept");
      }
    }
    return await consumeGatewayResponseToChat(res, modelId, body.stream === true, { estIn: estPromptTokensOfBody(body, plain), body });
  } catch (e) {
    // COSY 失败时尝试 MaaS 备用通道
    try {
      const mres = await chatViaMaas(cred, { ...body, model: modelEntry.key });
      if (mres.ok) return passthroughMaasResponse(mres, modelId);
    } catch {}
    let st = Number(e?.status || 502);
    if (st === 403) st = 503;
    const resp = errorResp(st, e?.message || String(e), e?.expired === true ? "expired" : "kept");
    if (e?.retryAfter) resp.headers.set("retry-after", String(e.retryAfter));
    else if (st === 429) resp.headers.set("retry-after", "20");
    return resp;
  }
}

// MaaS 返回的是标准 OpenAI SSE/JSON，直接透传（去掉压缩头避免客户端重复解压）
function passthroughMaasResponse(res, modelId) {
  const headers = new Headers(res.headers);
  headers.delete("content-encoding");
  headers.delete("content-length");
  headers.delete("transfer-encoding");
  headers.set("content-type", res.headers.get("content-type") || (res.headers.get("content-type")?.includes("stream") ? "text/event-stream" : "application/json"));
  return new Response(res.body, { status: res.status, headers });
}

// ---------------------------------------------------------------------------
// 登录方式 1：QwenWork 官方设备流登录 + 自开 Google Chrome 确认
// ---------------------------------------------------------------------------
function deviceFlowMethod() {
  return {
    type: "oauth",
    label: "千问办公设备流登录（自开独立 Chrome 授权）",
    prompts: [],
    async authorize() {
      const { verifier, challenge } = makePkce();
      const nonce = crypto.randomUUID();
      const machineId = crypto.randomUUID();
      const authUrl = new URL("/device/selectAccounts", GATEWAY);
      authUrl.searchParams.set("challenge", challenge);
      authUrl.searchParams.set("challenge_method", "S256");
      authUrl.searchParams.set("nonce", nonce);
      authUrl.searchParams.set("machine_id", machineId);
      authUrl.searchParams.set("client_id", CLIENT_ID);
      authUrl.searchParams.set("redirect_uri", REDIRECT_URI);

      let win = null;
      let taskResolve, taskReject;
      const task = new Promise((res, rej) => { taskResolve = res; taskReject = rej; });
      task.catch(() => {});

      const pollJob = (async () => {
        try {
          win = await launchChromeWindow({ startUrl: authUrl.href, namespace: "qwenwork-affiliate", rootDir: process.env.MAGPIE_QWENWORK_AFFILIATE_DATA_DIR || "D:/MagpieData/qwenwork-affiliate" });
          const deadline = Date.now() + 10 * 60_000;
          let intervalMs = 1800;

          while (Date.now() < deadline) {
            await new Promise((r) => setTimeout(r, intervalMs));
            const u = new URL(`${GATEWAY}/api/v1/deviceToken/poll`);
            u.searchParams.set("nonce", nonce);
            u.searchParams.set("verifier", verifier);
            u.searchParams.set("challenge_method", "S256");
            let res;
            try {
              res = await fetchWithTimeout(u.href, { method: "GET", headers: qwenworkClientHeaders() }, 20_000);
            } catch { continue; } // 网络抖动继续轮询
            const txt = await res.text();
            // 404（空 body 或 {}）表示用户尚未在浏览器确认
            if (res.status === 404) continue;
            let j = null;
            try { j = txt ? JSON.parse(txt) : {}; } catch {}
            if (res.status === 200 && (j?.token || j?.device_token)) {
              if (j.code_challenge && j.code_challenge !== challenge) {
                taskReject(new Error("设备流 code_challenge 校验不一致"));
                return;
              }
              const access = String(j.token || j.device_token);
              const rt = String(j.refresh_token || "");
              let exp = Date.now() + Number(j.expires_in || 7200) * 1000;
              if (j.expires_at) { const t = Date.parse(j.expires_at); if (Number.isFinite(t)) exp = t; }
              // 读取 account-context 获取 uid / name / email（同时补全 COSY 所需的 uid）
              let userInfo = {};
              let ident = { identity: "c" };
              try {
                const cr = await fetchWithTimeout(ACCOUNT_CONTEXT_BASIC, { headers: qwenworkClientHeaders({ Authorization: `Bearer ${access}` }) }, 15_000);
                if (cr.ok) {
                  const cj = await cr.json();
                  const d = unwrap(cj);
                  userInfo = d.user || d || {};
                  ident = accountIdentity(cj);
                }
              } catch {}
              const uid = userInfo.id || userInfo.user_id || userInfo.uid || j.user_id || (() => { try { return JSON.parse(Buffer.from(access.split(".")[1], "base64url").toString("utf8"))?.sub; } catch { return undefined; } })();
              const name = userInfo.name || userInfo.username || userInfo.nick_name || j.user_name;
              const email = userInfo.email || "";
              taskResolve({
                type: "success",
                access,
                refresh: rt,
                expires: exp - EXPIRY_SKEW_MS,
                deviceChat: true,
                deviceToken: access,
                deviceRefresh: rt,
                machineId,
                deviceIdentity: { target: ident.identity || "c", ...(ident.teamId ? { teamId: ident.teamId } : {}), machineId },
                ...(uid ? { uid: String(uid), accountId: name || String(uid).slice(0, 10) } : {}),
                ...(name ? { name } : {}),
                email: email || (uid ? `uid_${String(uid).slice(0, 8)}` : "qwenwork"),
                ...(userInfo.phone || userInfo.phoneNumber ? { phoneLabel: String(userInfo.phone || userInfo.phoneNumber) } : {}),
                metadata: {
                  machineId,
                  identity: ident.identity || "c",
                  ...(ident.teamId ? { teamId: ident.teamId } : {}),
                  authOrigin: GATEWAY,
                  clientId: CLIENT_ID,
                },
              });
              return;
            }
            if (res.status === 403 || /INVALID_DEVICE_FLOW|EXPIRED|DENIED/i.test(String(j?.errorCode || j?.code || ""))) {
              taskReject(new Error(`设备授权被拒绝或已失效: ${j?.message || j?.errorCode || res.status}`));
              return;
            }
            if (res.status === 429) intervalMs = Math.min(10_000, intervalMs + 2000);
          }
          taskReject(new Error("千问办公设备授权超时（10 分钟），请重新发起登录"));
        } catch (e) {
          taskReject(e);
        }
      })();
      pollJob.catch(() => {});

      return {
        url: "",
        method: "auto",
        opened: true,
        instructions: "已自开独立 Google Chrome 打开千问办公授权页，请选择个人账号并点击允许授权；完成后窗口会自动关闭。",
        async callback() {
          try {
            return await task;
          } catch (e) {
            return { type: "failed", error: e?.message || String(e) };
          } finally {
            if (win) { await win.close().catch(() => {}); win = null; }
          }
        },
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 登录方式 2：读取本机千问办公桌面端登录态（只读 %APPDATA%/QwenWorkCN/，DPAPI + AES-256-GCM 解密）
// 注意：桌面端持有的 RT 不与本插件轮换共用——桌面凭证导入后实时沿用桌面 token；若过期则明确提示用设备流重新登录，避免互踢。
// ---------------------------------------------------------------------------
function decryptDpapiWindows(buf) {
  // 使用 PowerShell 内置 System.Security.Cryptography.ProtectedData 在当前用户会话下解密（无需第三方依赖）
  const script = `
param($b64)
Add-Type -AssemblyName System.Security
$bytes = [Convert]::FromBase64String($b64)
$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($plain))
`;
  const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script, buf.toString("base64")], { encoding: "utf8", timeout: 15_000, windowsHide: true });
  if (r.status !== 0 || !r.stdout?.trim()) throw new Error(`DPAPI 解密失败: ${String(r.stderr || "").slice(0, 120)}`);
  return Buffer.from(r.stdout.trim(), "base64");
}

function readDesktopAuthFile() {
  const appData = process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming");
  const baseDir = process.env.QWENWORK_DESKTOP_AUTH_DIR || path.join(appData, "QwenWorkCN");
  const statePath = path.join(baseDir, "Local State");
  const datPath = path.join(baseDir, "auth-v2.dat");
  if (!fs.existsSync(datPath) || !fs.existsSync(statePath)) {
    throw new Error(`未找到本机千问办公桌面端登录凭据（检查路径 ${baseDir} 下是否存在 auth-v2.dat 与 Local State）`);
  }
  const state = JSON.parse(fs.readFileSync(statePath, "utf8"));
  const encKeyB64 = state?.os_crypt?.encrypted_key;
  if (!encKeyB64) throw new Error("桌面端 Local State 缺少 os_crypt.encrypted_key");
  let masterBlob = Buffer.from(encKeyB64, "base64");
  if (masterBlob.subarray(0, 5).toString("ascii") === "DPAPI") masterBlob = masterBlob.subarray(5);
  const masterKey = decryptDpapiWindows(masterBlob);
  const blob = fs.readFileSync(datPath);
  if (blob.length < 31 || blob.subarray(0, 3).toString("ascii") !== "v10") throw new Error("桌面端 auth-v2.dat 格式不正确（缺少 v10 头）");
  const iv = blob.subarray(3, 15);
  const tag = blob.subarray(blob.length - 16);
  const ct = blob.subarray(15, blob.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", masterKey, iv);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  const doc = JSON.parse(plain);
  if (!doc?.token) throw new Error("桌面端凭据解密后缺少 token");
  return { doc, baseDir };
}

function desktopImportMethod() {
  return {
    type: "oauth",
    label: "读取本机千问办公桌面端登录态（只读解密导入）",
    prompts: [],
    async authorize() {
      // 先在 authorize 阶段校验文件是否存在（不存在直接 throw，不弹浏览器也不让宿主空等）
      const appData = process.env.APPDATA || path.join(os.homedir(), "AppData", "Roaming");
      const dir = process.env.QWENWORK_DESKTOP_AUTH_DIR || path.join(appData, "QwenWorkCN");
      if (!fs.existsSync(path.join(dir, "auth-v2.dat")) || !fs.existsSync(path.join(dir, "Local State"))) {
        throw new Error(`本机未检测到千问办公桌面端登录态（${dir} 下无 auth-v2.dat / Local State），请改用「设备流登录」`);
      }
      return {
        url: "",
        method: "auto",
        instructions: "正在只读解密本机桌面端凭据并读取账户信息…",
        async callback() {
          try {
            const { doc } = readDesktopAuthFile();
            const access = String(doc.token);
            const machineId = crypto.randomUUID();
            let userInfo = {};
            const cr = await fetchWithTimeout(ACCOUNT_CONTEXT_BASIC, { headers: qwenworkClientHeaders({ Authorization: `Bearer ${access}` }) }, 15_000);
            if (cr.ok) {
              const d = unwrap(await cr.json());
              userInfo = d.user || d || {};
            }
            const exp = Date.parse(doc.expiresAt || "") || (() => { try { return JSON.parse(Buffer.from(access.split(".")[1], "base64url").toString("utf8"))?.exp * 1000; } catch { return null; } })() || Date.now() + 3600_000;
            const uid = userInfo.id || userInfo.user_id || "";
            return {
              type: "success",
              access,
              refresh: String(doc.refreshToken || ""),
              deviceToken: access,
              deviceRefresh: String(doc.refreshToken || ""),
              expires: exp - EXPIRY_SKEW_MS,
              machineId,
              deviceChat: true,
              deviceIdentity: { target: "c", machineId },
              ...(uid ? { uid: String(uid), accountId: userInfo.name || String(uid).slice(0, 10) } : {}),
              email: userInfo.email || "desktop-import",
              metadata: { machineId, identity: "c", importedFromDesktop: true, note: "从桌面端导入；若提示过期请用设备流独立登录" },
            };
          } catch (e) {
            return { type: "failed", error: `读取桌面端登录态失败: ${e?.message || e}` };
          }
        },
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 登录方式 3：粘贴 token / refresh_token / Cookie 登录
// ---------------------------------------------------------------------------
function pasteTokenMethod() {
  return {
    type: "oauth",
    label: "千问办公粘贴 deviceToken / refresh_token 登录",
    prompts: [
      {
        type: "password", key: "credential",
        message: "粘贴千问办公 device token（或 JSON {\"token\":...,\"refreshToken\":...}）或 refresh_token",
        placeholder: "粘贴 token 或 refresh_token", validate: (v) => String(v || "").trim() ? undefined : "请粘贴 token",
      },
    ],
    async authorize(inputs) {
      const raw = String(inputs?.credential || "").trim();
      return {
        url: "",
        method: "auto",
        instructions: "正在校验粘贴的千问办公凭证…",
        async callback() {
          try {
            const machineId = crypto.randomUUID();
            let token = "";
            let rt = "";
            if (raw.startsWith("{")) {
              const j = JSON.parse(raw);
              token = String(j.token || j.accessToken || j.access || "");
              rt = String(j.refreshToken || j.refresh_token || j.refresh || "");
            } else {
              token = raw.replace(/^bearer\s+/i, "").trim();
            }
            // 若直接就是 refresh_token（不透明串且 account-context 401），用 refresh 换 access
            let access = token;
            if (token) {
              let cr = await fetchWithTimeout(ACCOUNT_CONTEXT_BASIC, { headers: qwenworkClientHeaders({ Authorization: `Bearer ${access}` }) }, 15_000);
              if (!cr.ok && rt) {
                const ref = await refreshDeviceToken({ refreshToken: rt, target: "c", machineId });
                access = ref.access; rt = ref.refresh;
                cr = await fetchWithTimeout(ACCOUNT_CONTEXT_BASIC, { headers: qwenworkClientHeaders({ Authorization: `Bearer ${access}` }) }, 15_000);
              }
              if (!cr.ok) {
                // 也许粘贴的是 refresh_token，尝试直接当 refresh_token 用
                const ref = await refreshDeviceToken({ refreshToken: token, target: "c", machineId }).catch(() => null);
                if (ref) {
                  access = ref.access; rt = ref.refresh;
                  cr = await fetchWithTimeout(ACCOUNT_CONTEXT_BASIC, { headers: qwenworkClientHeaders({ Authorization: `Bearer ${access}` }) }, 15_000);
                }
              }
              if (!cr.ok) return { type: "failed", error: `Token 校验未通过（HTTP ${cr.status}），请检查是否已过期` };
              const d = unwrap(await cr.json());
              const u = d.user || {};
              const uid = u.id || u.user_id || "";
              let exp = Date.now() + 7200_000;
              try { exp = JSON.parse(Buffer.from(access.split(".")[1], "base64url").toString("utf8"))?.exp * 1000 || exp; } catch {}
              return {
                type: "success", access, refresh: rt, deviceToken: access, deviceRefresh: rt,
                expires: exp - EXPIRY_SKEW_MS, machineId, deviceChat: true,
                deviceIdentity: { target: "c", machineId },
                ...(uid ? { uid: String(uid), accountId: u.name || String(uid).slice(0, 10) } : {}),
                email: u.email || "qwenwork",
                metadata: { machineId, identity: "c" },
              };
            }
            return { type: "failed", error: "未识别到有效 token" };
          } catch (e) {
            return { type: "failed", error: `凭证导入失败: ${e?.message || e}` };
          }
        },
      };
    },
  };
}

// ---------------------------------------------------------------------------
// 插件工厂：只注册 qwenwork-affiliate 这 1 个 provider（绝不占用 qwenwork / qwenwork-intl）
// 只导出工厂函数，其余挂到 _internal 普通对象。
// ---------------------------------------------------------------------------
export async function QwenworkAffiliatePlugin(input = {}, options = {}) {
  const client = input?.client;
  const defaultModels = {};
  for (const m of STATIC_MODELS) defaultModels[m.key] = configModelFromEntry(m);

  return {
    async config(config) {
      config.provider ??= {};
      const was = config.provider[PROVIDER_ID] ?? {};
      config.provider[PROVIDER_ID] = { name: "千问办公增强版 (Affiliate)", npm: "@ai-sdk/openai-compatible", api: `${GATEWAY}/v1`, ...was, models: { ...defaultModels, ...(was.models ?? {}) } };
    },
    provider: {
      id: PROVIDER_ID,
      npm: "@ai-sdk/openai-compatible",
      name: "千问办公增强版 (Affiliate)",
      api: `${GATEWAY}/v1`,
      async models(provider, { auth } = {}) {
        if (!auth || auth.type !== "oauth") return provider.models || defaultModels;
        try {
          const cred = await freshAuthForUse(async () => auth, client, false);
          const cat = await fetchLiveModelCatalog(cred);
          const out = {};
          for (const m of cat) out[m.key] = configModelFromEntry(m);
          for (const [k, v] of Object.entries(provider.models || {})) if (out[k]) out[k] = { ...out[k], ...v, id: k };
          return Object.keys(out).length ? out : (provider.models || defaultModels);
        } catch (e) {
          if (e?.expired) throw Object.assign(new Error(e.message), { signIn: "expired" });
          return provider.models || defaultModels;
        }
      },
    },
    auth: {
      provider: PROVIDER_ID,
      refreshLead: REFRESH_LEAD_MS,
      methods: [deviceFlowMethod(), desktopImportMethod(), pasteTokenMethod()],
      async refresh(auth) {
        if (!auth || auth.type !== "oauth") return undefined;
        try {
          return await renewAuthObject(auth);
        } catch (e) {
          // 宿主语义：401/明确 token 失效抛带 signIn:"expired" 的 Error；403/429/5xx/超时一律 signIn:"kept"
          throw Object.assign(new Error(e?.message || String(e)), { signIn: e?.expired ? "expired" : "kept" });
        }
      },
      async usage(getAuth) {
        return handleUsage(getAuth, client);
      },
      async checkin(getAuth) {
        return handleCheckin(getAuth, client);
      },
      async loader(getAuth) {
        return {
          baseURL: `${GATEWAY}/v1`,
          apiKey: "qwenwork-affiliate",
          async fetch(input, init = {}) {
            const url = typeof input === "string" ? input : input instanceof URL ? input.href : input?.url || "";
            const pathname = (() => { try { return new URL(url).pathname; } catch { return url; } })();
            if (/\/models\/?$/.test(pathname)) {
              try {
                const cred = await freshAuthForUse(getAuth, client, false);
                const cat = await fetchLiveModelCatalog(cred);
                return jsonResp(200, { object: "list", data: cat.map((m) => ({ id: m.key, object: "model", created: 1767225600, owned_by: "qwenwork" })) });
              } catch (e) {
                return jsonResp(200, { object: "list", data: STATIC_MODELS.map((m) => ({ id: m.key, object: "model", created: 1767225600, owned_by: "qwenwork" })) });
              }
            }
            if (!/\/chat\/completions\/?$/.test(pathname)) {
              return errorResp(404, "千问办公增强版桥接仅提供 /chat/completions 与 /models");
            }
            let body = {};
            try {
              const raw = typeof init?.body === "string" ? init.body : input instanceof Request ? await input.clone().text() : "{}";
              body = JSON.parse(raw || "{}");
            } catch {
              return errorResp(400, "请求体不是有效 JSON");
            }
            const __hsInit = init?.headers ? new Headers(init.headers) : null;
            const __hsInput = input instanceof Request ? input.headers : null;
            const __hostSession = (__hsInit?.get("x-magpie-session") || __hsInit?.get("x-magpie-conversation") || __hsInput?.get("x-magpie-session") || "") || "";
            return handleChat(getAuth, client, body, init?.signal || (input instanceof Request ? input.signal : undefined), __hostSession);
          },
        };
      },
    },
  };
}

export const _internal = {
  PROVIDER_ID, GATEWAY, CLIENT_ID, REDIRECT_URI, COSY_VERSION,
  STATIC_MODELS, ALPHABET, encodeBody, decodeBody, looksEncoded,
  cosyHeaders, chatHeadersClean, buildGatewayBody, convertMessagesForGateway,
  consumeGatewayResponseToChat, parseGatewayFrameSync, refreshDeviceToken, renewAuthObject,
  fetchAccountContext, fetchWallets, parseUsagePayload, handleUsage, handleCheckin,
  nextBeijing0020, atLeastOneHourUntil, accountIdentity, qwenworkClientHeaders,
  deviceFlowMethod, desktopImportMethod, pasteTokenMethod, readDesktopAuthFile,
  handleChat, fetchLiveModelCatalog, inflightRefreshes,
  saveCheckinState, loadCheckinState, checkinStateFile, persistRenewedAuth,
};
