// Shop Ledger API: login, roles, products, bills. Runs as a Netlify Function and keeps
// everything in one Netlify Blobs store. Standard Node modules only, plus @netlify/blobs.
import { getStore } from "@netlify/blobs";
import { scrypt as scryptCb, randomBytes, timingSafeEqual, createHmac } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCb);

const COOKIE = "sl_session";
const SESSION_SECONDS = 14 * 24 * 3600;
const RECENT_SHARDS = 3; // current month + 2 before it are sent by default
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_FAILS = 8;

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}
const fail = (status, message, extra) => {
  throw new HttpError(status, message, extra);
};

const respond = (status, body, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  });

const r2 = (x) => Math.round((x + Number.EPSILON) * 100) / 100;
const r3 = (x) => Math.round((x + Number.EPSILON) * 1000) / 1000;
const isNum = (v) => typeof v === "number" && Number.isFinite(v);
const str = (v, max) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const clone = (o) => JSON.parse(JSON.stringify(o));

const shop = () => getStore({ name: "shop", consistency: "strong" });

/* ---------- storage helpers ---------- */

// Read-modify-write with an ETag check, so two people saving at once never overwrite each other.
async function update(store, key, fallback, mutate) {
  for (let attempt = 0; attempt < 10; attempt++) {
    const cur = await store.getWithMetadata(key, { type: "json" });
    const base = cur ? cur.data : clone(fallback);
    const next = (await mutate(base)) ?? base;
    const res = cur
      ? await store.setJSON(key, next, { onlyIfMatch: cur.etag })
      : await store.setJSON(key, next, { onlyIfNew: true });
    if (res && res.modified) return next;
    await new Promise((r) => setTimeout(r, 20 + Math.random() * 60));
  }
  fail(409, "The shop is busy right now. Please try again.");
}

const bumpRev = (store) => update(store, "meta/rev", { n: 0 }, (d) => ({ n: (d.n || 0) + 1 }));

let secretCache = null;
async function getSecret(store) {
  if (secretCache) return secretCache;
  let s = await store.get("meta/secret", { type: "json" });
  if (!s) {
    await store.setJSON("meta/secret", { value: randomBytes(32).toString("hex") }, { onlyIfNew: true });
    s = await store.get("meta/secret", { type: "json" });
  }
  secretCache = s.value;
  return secretCache;
}

/* ---------- passwords and sessions ---------- */

async function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, "hex") : randomBytes(16);
  const hash = await scrypt(password, salt, 64);
  return { salt: salt.toString("hex"), hash: hash.toString("hex") };
}
async function checkPassword(user, password) {
  const { hash } = await hashPassword(password, user.salt);
  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(user.hash, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}
const b64 = (s) => Buffer.from(s).toString("base64url");
const sign = (secret, payload) => createHmac("sha256", secret).update(payload).digest("hex");

async function makeCookie(store, user, secure) {
  const secret = await getSecret(store);
  const payload = b64(JSON.stringify({ u: user.username, e: Math.floor(Date.now() / 1000) + SESSION_SECONDS, v: user.pv || 0 }));
  const value = payload + "." + sign(secret, payload);
  return `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_SECONDS}${secure ? "; Secure" : ""}`;
}
const clearCookie = (secure) => `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? "; Secure" : ""}`;

function readCookie(req, name) {
  const raw = req.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

async function sessionUser(req, store) {
  const token = readCookie(req, COOKIE);
  if (!token) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const secret = await getSecret(store);
  const good = sign(secret, payload);
  const a = Buffer.from(sig);
  const b = Buffer.from(good);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  let data;
  try {
    data = JSON.parse(Buffer.from(payload, "base64url").toString());
  } catch {
    return null;
  }
  if (!data || data.e < Date.now() / 1000) return null;
  const user = await store.get("users/" + data.u, { type: "json" });
  if (!user || user.disabled || (user.pv || 0) !== data.v) return null;
  return user;
}

const publicUser = (u) => ({ username: u.username, name: u.name, role: u.role, disabled: !!u.disabled });

const USERNAME_RE = /^[a-z0-9._-]{3,30}$/;
function cleanUsername(v) {
  const u = str(v, 30).toLowerCase();
  if (!USERNAME_RE.test(u)) fail(400, "Username must be 3 to 30 letters, numbers, dots, dashes or underscores.");
  return u;
}
function cleanPassword(v) {
  if (typeof v !== "string" || v.length < 8) fail(400, "Password must be at least 8 characters.");
  if (v.length > 200) fail(400, "Password is too long.");
  return v;
}

/* ---------- request plumbing ---------- */

async function readBody(req) {
  const len = Number(req.headers.get("content-length") || 0);
  if (len > 64 * 1024) fail(413, "That request is too large.");
  const text = await req.text();
  if (!text) return {};
  if (text.length > 64 * 1024) fail(413, "That request is too large.");
  try {
    const v = JSON.parse(text);
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error();
    return v;
  } catch {
    fail(400, "That request could not be read.");
  }
}

const monthKey = (iso) => iso.slice(0, 4) + iso.slice(5, 7); // YYYYMM
const INVOICE_ID_RE = /^b(\d{6})-[A-Za-z0-9-]{1,40}$/;
const PRODUCT_ID_RE = /^[A-Za-z0-9_-]{1,60}$/;

function need(user, role) {
  if (!user) fail(401, "Please sign in.");
  if (role === "owner" && user.role !== "owner") fail(403, "Only the owner can do that.");
}

function forRole(user, products, invoices) {
  if (user.role === "owner") return { products, invoices };
  const p = {};
  for (const [id, o] of Object.entries(products)) {
    const { cost, ...rest } = o;
    p[id] = rest;
  }
  const inv = {};
  for (const [id, o] of Object.entries(invoices)) inv[id] = stripInvoiceCost(o);
  return { products: p, invoices: inv };
}
function stripInvoiceCost(inv) {
  return { ...inv, items: (inv.items || []).map(({ cost, ...rest }) => rest) };
}

/* ---------- handlers ---------- */

async function loadAll(store, user, older) {
  const [prod, conf, shards] = await Promise.all([
    store.get("data/products", { type: "json" }),
    store.get("data/config", { type: "json" }),
    store.list({ prefix: "inv/" }),
  ]);
  let keys = shards.blobs.map((b) => b.key).sort().reverse();
  if (!older) keys = keys.slice(0, RECENT_SHARDS);
  const docs = await Promise.all(keys.map((k) => store.get(k, { type: "json" })));
  const invoices = {};
  for (const d of docs) Object.assign(invoices, (d && d.docs) || {});
  const scoped = forRole(user, (prod && prod.docs) || {}, invoices);
  return { products: scoped.products, invoices: scoped.invoices, config: (conf && conf.docs) || {} };
}

function cleanProduct(b) {
  const name = str(b.name, 200);
  if (!name) fail(400, "Enter a product name.");
  const num = (v, label) => {
    if (!isNum(v) || v < 0 || v > 1e9) fail(400, `${label} must be a number, zero or more.`);
    return r3(v);
  };
  const p = {
    name,
    sku: str(b.sku, 60),
    unit: str(b.unit, 20) || "pcs",
    cost: num(b.cost ?? 0, "Cost price"),
    price: num(b.price, "Selling price"),
    stock: num(b.stock ?? 0, "Stock"),
    low: num(b.low ?? 5, "Low-stock warning"),
  };
  if (b.sample === true) p.sample = true;
  return p;
}

const LOGO_RE = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
function cleanLogo(v) {
  if (typeof v !== "string" || !v) return "";
  if (v.length > 48000) fail(400, "That logo is too large. Choose a smaller image.");
  if (!LOGO_RE.test(v)) fail(400, "The logo must be a PNG, JPG or WebP image.");
  return v;
}
function cleanConfig(b) {
  return {
    logo: cleanLogo(b.logo),
    shopName: str(b.shopName, 80) || "My Shop",
    address: str(b.address, 200),
    phone: str(b.phone, 40),
    currency: str(b.currency, 6) || "৳",
    prefix: str(b.prefix, 10),
  };
}

async function createInvoice(store, user, b) {
  if (!Array.isArray(b.items) || b.items.length < 1 || b.items.length > 100) fail(400, "Add at least one item.");
  const want = new Map(); // pid -> {qty, price list}
  const lines = [];
  for (const it of b.items) {
    const pid = str(it && it.pid, 60);
    if (!PRODUCT_ID_RE.test(pid)) fail(400, "An item on the bill is not valid.");
    if (!isNum(it.qty) || it.qty <= 0 || it.qty > 1e6) fail(400, "Each quantity must be above zero.");
    if (!isNum(it.price) || it.price < 0 || it.price > 1e9) fail(400, "Each rate must be zero or more.");
    lines.push({ pid, qty: r3(it.qty), price: r2(it.price) });
    want.set(pid, r3((want.get(pid) || 0) + it.qty));
  }
  const discountIn = b.discount == null ? 0 : b.discount;
  const paidIn = b.paid == null ? 0 : b.paid;
  if (!isNum(discountIn) || discountIn < 0 || !isNum(paidIn) || paidIn < 0) fail(400, "Discount and payment must be zero or more.");

  // 1. take the stock, all or nothing
  const snap = {};
  await update(store, "data/products", { docs: {} }, (d) => {
    const short = [];
    for (const [pid, qty] of want) {
      const p = d.docs[pid];
      if (!p) fail(409, "A product on this bill no longer exists. Refresh and try again.", { short: [pid] });
      if (qty > p.stock + 1e-9) short.push(`${p.name} (only ${p.stock} ${p.unit || ""} left)`);
    }
    if (short.length) fail(409, "Not enough stock for: " + short.join(", ") + ".", { short });
    for (const [pid, qty] of want) {
      const p = d.docs[pid];
      snap[pid] = { name: p.name, unit: p.unit || "", cost: p.cost || 0 };
      p.stock = r3(p.stock - qty);
    }
    return d;
  });

  const giveBack = async () => {
    try {
      await update(store, "data/products", { docs: {} }, (d) => {
        for (const [pid, qty] of want) if (d.docs[pid]) d.docs[pid].stock = r3(d.docs[pid].stock + qty);
        return d;
      });
    } catch (e) {
      console.error("could not return stock", e);
    }
  };

  try {
    // 2. number and 3. save
    const counter = await update(store, "meta/counters", { invoice: 0 }, (c) => ({ ...c, invoice: (c.invoice || 0) + 1 }));
    const no = counter.invoice;
    const date = new Date().toISOString();
    const items = lines.map((l) => ({ pid: l.pid, name: snap[l.pid].name, unit: snap[l.pid].unit, qty: l.qty, price: l.price, cost: snap[l.pid].cost }));
    const subtotal = r2(items.reduce((s, i) => s + i.qty * i.price, 0));
    const discount = r2(Math.min(discountIn, subtotal));
    const total = r2(subtotal - discount);
    const paid = r2(Math.min(paidIn, total));
    const id = `b${monthKey(date)}-${String(no).padStart(6, "0")}-${randomBytes(2).toString("hex").slice(0, 3)}`;
    const invoice = {
      no,
      date,
      customer: str(b.customer, 120) || "Walk-in customer",
      phone: str(b.phone, 40),
      items,
      subtotal,
      discount,
      total,
      paid,
      payments: paid > 0 ? [{ date, amount: paid, by: user.username }] : [],
      note: str(b.note, 300),
      cancelled: false,
      createdBy: user.username,
    };
    await update(store, "inv/" + monthKey(date), { docs: {} }, (d) => {
      d.docs[id] = invoice;
      return d;
    });
    await bumpRev(store);
    const out = { ...invoice, id };
    return user.role === "owner" ? out : stripInvoiceCost(out);
  } catch (e) {
    await giveBack();
    throw e;
  }
}

async function updateInvoice(store, id, mutate) {
  const m = INVOICE_ID_RE.exec(id);
  if (!m) fail(404, "Bill not found.");
  let result;
  await update(store, "inv/" + m[1], { docs: {} }, (d) => {
    const inv = d.docs[id];
    if (!inv) fail(404, "Bill not found.");
    result = mutate(inv);
    return d;
  });
  return result;
}

/* ---------- router ---------- */

async function route(req, store, secure) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api/, "").replace(/\/+$/, "") || "/";
  const method = req.method.toUpperCase();

  if (method !== "GET" && req.headers.get("x-requested-with") !== "shop") fail(403, "Request blocked.");

  // --- sign-in, no session needed ---
  if (method === "POST" && path === "/login") {
    const b = await readBody(req);
    const username = str(b.username, 30).toLowerCase();
    const password = typeof b.password === "string" ? b.password : "";
    const user = USERNAME_RE.test(username) ? await store.get("users/" + username, { type: "json" }) : null;
    const wrong = () => fail(401, "Wrong username or password.");
    if (!user) {
      await hashPassword(password || "x", null); // same work as a real check
      wrong();
    }
    const now = Date.now();
    const att = (await store.get("attempts/" + username, { type: "json" })) || { t: [] };
    const recent = att.t.filter((t) => now - t < LOGIN_WINDOW_MS);
    if (recent.length >= LOGIN_MAX_FAILS) fail(429, "Too many wrong attempts. Wait 15 minutes and try again.");
    const ok = !user.disabled && (await checkPassword(user, password));
    if (!ok) {
      recent.push(now);
      await store.setJSON("attempts/" + username, { t: recent });
      wrong();
    }
    if (att.t.length) await store.delete("attempts/" + username);
    return respond(200, { me: publicUser(user) }, { "Set-Cookie": await makeCookie(store, user, secure) });
  }

  if (method === "POST" && path === "/setup") {
    const b = await readBody(req);
    const code = process.env.SETUP_CODE;
    if (code && b.code !== code) fail(403, "That setup code is not right.");
    const username = cleanUsername(b.username);
    const name = str(b.name, 60) || username;
    const password = cleanPassword(b.password);
    const flag = await store.setJSON("meta/owner", { at: new Date().toISOString() }, { onlyIfNew: true });
    if (!flag.modified) fail(409, "Setup is already finished. Sign in instead.");
    const { salt, hash } = await hashPassword(password);
    const user = { username, name, role: "owner", salt, hash, pv: 0, created: new Date().toISOString() };
    await store.setJSON("users/" + username, user, { onlyIfNew: true });
    return respond(200, { me: publicUser(user) }, { "Set-Cookie": await makeCookie(store, user, secure) });
  }

  if (method === "POST" && path === "/logout") {
    return respond(200, { ok: true }, { "Set-Cookie": clearCookie(secure) });
  }

  // --- everything below needs a session ---
  const user = await sessionUser(req, store);
  if (path === "/me" && method === "GET") {
    if (!user) {
      const owner = await store.get("meta/owner", { type: "json" });
      throw new HttpError(401, "Please sign in.", { setup: !owner, needsCode: !owner && !!process.env.SETUP_CODE });
    }
    return respond(200, { me: publicUser(user) });
  }
  need(user);

  if (path === "/all" && method === "GET") {
    const q = url.searchParams;
    const revDoc = await store.get("meta/rev", { type: "json" });
    const rev = (revDoc && revDoc.n) || 0;
    const known = Number(q.get("rev"));
    if (known === rev) return respond(200, { rev, unchanged: true });
    const data = await loadAll(store, user, q.get("older") === "1");
    return respond(200, { rev, me: publicUser(user), ...data });
  }

  if (path === "/backup" && method === "GET") {
    need(user, "owner");
    const data = await loadAll(store, user, true);
    return respond(200, { app: "shop-ledger", version: 1, saved: new Date().toISOString(), ...data });
  }

  // products and settings (owner)
  let m;
  if ((m = /^\/products\/([^/]+)$/.exec(path))) {
    const id = decodeURIComponent(m[1]);
    if (!PRODUCT_ID_RE.test(id)) fail(400, "That product id is not valid.");
    if (method === "PUT") {
      need(user, "owner");
      const clean = cleanProduct(await readBody(req));
      await update(store, "data/products", { docs: {} }, (d) => {
        d.docs[id] = clean;
        return d;
      });
      await bumpRev(store);
      return respond(200, { ok: true });
    }
    if (method === "DELETE") {
      need(user, "owner");
      await update(store, "data/products", { docs: {} }, (d) => {
        delete d.docs[id];
        return d;
      });
      await bumpRev(store);
      return respond(200, { ok: true });
    }
  }
  if ((m = /^\/products\/([^/]+)\/receive$/.exec(path)) && method === "POST") {
    const id = decodeURIComponent(m[1]);
    const b = await readBody(req);
    if (!isNum(b.qty) || b.qty <= 0 || b.qty > 1e9) fail(400, "Enter the quantity you received.");
    const cost = user.role === "owner" && isNum(b.cost) && b.cost >= 0 ? r3(b.cost) : null;
    await update(store, "data/products", { docs: {} }, (d) => {
      const p = d.docs[id];
      if (!p) fail(404, "Product not found.");
      p.stock = r3(p.stock + b.qty);
      if (cost !== null) p.cost = cost;
      return d;
    });
    await bumpRev(store);
    return respond(200, { ok: true });
  }
  if (path === "/config" && method === "PUT") {
    need(user, "owner");
    const cfg = cleanConfig(await readBody(req));
    await update(store, "data/config", { docs: {} }, (d) => {
      d.docs.main = cfg;
      return d;
    });
    await bumpRev(store);
    return respond(200, { ok: true });
  }

  // bills
  if (path === "/invoices" && method === "POST") {
    return respond(200, await createInvoice(store, user, await readBody(req)));
  }
  if ((m = /^\/invoices\/([^/]+)\/pay$/.exec(path)) && method === "POST") {
    const b = await readBody(req);
    if (!isNum(b.amount) || b.amount <= 0) fail(400, "Enter the amount received.");
    await updateInvoice(store, decodeURIComponent(m[1]), (inv) => {
      if (inv.cancelled) fail(409, "This bill is cancelled.");
      const due = r2(inv.total - inv.paid);
      if (due <= 0.005) fail(409, "This bill is already paid.");
      if (b.amount > due + 0.005) fail(400, `That is more than the ${due} still due.`);
      inv.paid = r2(inv.paid + b.amount);
      inv.payments = [...(inv.payments || []), { date: new Date().toISOString(), amount: r2(b.amount), by: user.username }];
    });
    await bumpRev(store);
    return respond(200, { ok: true });
  }
  if ((m = /^\/invoices\/([^/]+)\/cancel$/.exec(path)) && method === "POST") {
    need(user, "owner");
    const items = await updateInvoice(store, decodeURIComponent(m[1]), (inv) => {
      if (inv.cancelled) fail(409, "This bill is already cancelled.");
      inv.cancelled = true;
      inv.cancelledAt = new Date().toISOString();
      inv.cancelledBy = user.username;
      return inv.items;
    });
    await update(store, "data/products", { docs: {} }, (d) => {
      for (const it of items) if (d.docs[it.pid]) d.docs[it.pid].stock = r3(d.docs[it.pid].stock + it.qty);
      return d;
    });
    await bumpRev(store);
    return respond(200, { ok: true });
  }

  // accounts
  if (path === "/password" && method === "POST") {
    const b = await readBody(req);
    if (typeof b.oldPassword !== "string" || !(await checkPassword(user, b.oldPassword))) fail(400, "Your current password is not right.");
    const next = cleanPassword(b.newPassword);
    const { salt, hash } = await hashPassword(next);
    // a new "pv" signs the person out on every other device; this device gets a fresh cookie
    const final = await update(store, "users/" + user.username, user, (u) => ({ ...u, salt, hash, pv: (u.pv || 0) + 1 }));
    return respond(200, { ok: true }, { "Set-Cookie": await makeCookie(store, final, secure) });
  }
  if (path === "/users" && method === "GET") {
    need(user, "owner");
    const list = await store.list({ prefix: "users/" });
    const users = (await Promise.all(list.blobs.map((b) => store.get(b.key, { type: "json" })))).filter(Boolean).map(publicUser);
    users.sort((a, b) => a.name.localeCompare(b.name));
    return respond(200, { users });
  }
  if (path === "/users" && method === "POST") {
    need(user, "owner");
    const b = await readBody(req);
    const username = cleanUsername(b.username);
    const role = b.role === "owner" ? "owner" : "staff";
    const { salt, hash } = await hashPassword(cleanPassword(b.password));
    const rec = { username, name: str(b.name, 60) || username, role, salt, hash, pv: 0, created: new Date().toISOString() };
    const res = await store.setJSON("users/" + username, rec, { onlyIfNew: true });
    if (!res.modified) fail(409, "That username is already taken.");
    return respond(200, { user: publicUser(rec) });
  }
  if ((m = /^\/users\/([^/]+)$/.exec(path)) && method === "PATCH") {
    need(user, "owner");
    const target = cleanUsername(decodeURIComponent(m[1]));
    const b = await readBody(req);
    const list = await store.list({ prefix: "users/" });
    const all = (await Promise.all(list.blobs.map((x) => store.get(x.key, { type: "json" })))).filter(Boolean);
    const cur = all.find((u) => u.username === target);
    if (!cur) fail(404, "Person not found.");
    const activeOwnersLeft = all.filter((u) => u.role === "owner" && !u.disabled && u.username !== target).length;
    const willDisable = b.disabled === true;
    const willDemote = b.role === "staff" && cur.role === "owner";
    if (target === user.username && (willDisable || willDemote)) fail(400, "You cannot disable or demote yourself.");
    if ((willDisable || willDemote) && cur.role === "owner" && activeOwnersLeft < 1) fail(400, "There must be at least one active owner.");
    let pw = null;
    if (b.password !== undefined) pw = await hashPassword(cleanPassword(b.password));
    await update(store, "users/" + target, cur, (u) => {
      const next = { ...u };
      if (b.name !== undefined) next.name = str(b.name, 60) || u.name;
      if (b.role === "owner" || b.role === "staff") next.role = b.role;
      if (typeof b.disabled === "boolean") next.disabled = b.disabled;
      if (pw) {
        next.salt = pw.salt;
        next.hash = pw.hash;
      }
      next.pv = (u.pv || 0) + 1; // signs this person out everywhere
      return next;
    });
    return respond(200, { ok: true });
  }

  fail(404, "Not found.");
}

export default async (req) => {
  try {
    const store = shop();
    const secure = new URL(req.url).protocol === "https:";
    return await route(req, store, secure);
  } catch (e) {
    if (e instanceof HttpError) return respond(e.status, { error: e.message, ...(e.extra || {}) });
    console.error(e);
    return respond(500, { error: "Something went wrong on the server. Please try again." });
  }
};

export const config = { path: "/api/*" };
