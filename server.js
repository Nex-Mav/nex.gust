import { DurableObject } from 'cloudflare:workers';
import crypto from 'node:crypto';
import page from './index.html';

const id = () => crypto.randomBytes(16).toString('hex');
const str = (v, n) => String(v ?? '').trim().slice(0, n);
const hash = (p, salt) => crypto.scryptSync(p, salt, 32).toString('hex');
const image = v => /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(v || '') && v.length < 1.5e6 ? v : '';

const RESULTS = {
  high: ['You know {n} so well they wanna give you a hug.', '{n} is wondering if you read their diary.', 'Certified best friend. {n} owes you snacks.', 'You and {n} basically share one brain.', '{n} would pick you for their team first.', 'Scary good. {n} has no secrets from you.', 'Matching bracelets with {n} are overdue.'],
  mid: ['Solid friend, but {n} still has some lore for you.', '{n} says: nice try, hang out more.', 'You know {n} about as well as their favourite barista.', 'Halfway to bestie. {n} is rooting for you.', '{n} is giving you a polite thumbs up.', 'Not bad. A sleepover with {n} would fix this.'],
  low: ['{n} is NOT your friend.', '{n} is pretending they do not know you either.', 'Did you just meet {n} five minutes ago?', '{n} has removed you from the group chat (emotionally).', 'Were you guessing? {n} can tell.', '{n} would like a word. A long one.', 'Somewhere, {n} just felt a chill.']
};
// Shuffled deck per page: no line repeats until the whole tier has been used.
function pick(u, tier) {
  u.decks ||= {};
  let d = u.decks[tier];
  if (!d || !d.length) {
    d = RESULTS[tier].map((_, i) => i).sort(() => Math.random() - .5);
    if (d[d.length - 1] === u.last) d.reverse();
    u.decks[tier] = d;
  }
  u.last = d.pop();
  return RESULTS[tier][u.last].replace('{n}', u.page.name);
}

const hits = new Map();
function limited(key, max) {
  const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < 60000);
  a.push(now); hits.set(key, a);
  return a.length > max;
}
const fail = (code, msg) => { throw { code, msg }; };
const publicPage = (name, u) => ({ user: name, ...u.page, views: u.views, hasQuiz: u.quiz.length > 0,
  questions: u.quiz.map(q => ({ q: q.q, options: [...q.a].sort(() => Math.random() - .5) })),
  board: u.board.slice(0, 20) });

function api(kv, method, parts, b, token, ip) {
  const [route, name] = parts;
  const me = /^[0-9a-f]{32}$/.test(token) ? kv.get('s:' + token) : null;
  // Images live under their own keys so no stored value gets too large.
  const load = n => { const u = kv.get('u:' + n); if (u) { u.page.avatar = kv.get('a:' + n) || ''; u.page.banner = kv.get('b:' + n) || ''; } return u; };
  const store = (n, u) => kv.put('u:' + n, { ...u, page: { ...u.page, avatar: '', banner: '' } });

  if (method === 'POST' && (route === 'signup' || route === 'login')) {
    if (limited('auth' + ip, 10)) fail(429, 'Too many tries. Wait a minute.');
    const n = str(b.user, 20).toLowerCase(), p = String(b.pass || '');
    if (!/^[a-z0-9_]{3,20}$/.test(n)) fail(400, 'Username: 3-20 letters, numbers or _');
    if (route === 'signup') {
      if (kv.get('u:' + n)) fail(409, 'That username is taken.');
      if (p.length < 8) fail(400, 'Password needs 8+ characters.');
      const salt = id();
      store(n, { salt, pw: hash(p, salt), views: 0, quiz: [], board: [], inbox: [],
        page: { name: n, bio: '', links: [], theme: 'midnight', avatar: '', banner: '', motion: 'wave', angle: 0, power: 8 } });
    } else { const u = kv.get('u:' + n); if (!u || hash(p, u.salt) !== u.pw) fail(401, 'Wrong username or password.'); }
    const t = id(); kv.put('s:' + t, n);
    return { token: t, user: n };
  }

  if (route === 'me') {
    if (!me) fail(401, 'Log in first.');
    const u = load(me);
    if (method === 'PUT') {
      const links = (Array.isArray(b.links) ? b.links : []).slice(0, 12)
        .map(l => ({ label: str(l.label, 30), url: str(l.url, 300) })).filter(l => /^https?:\/\//i.test(l.url));
      u.page = { name: str(b.name, 30) || me, bio: str(b.bio, 300), links,
        theme: ['midnight', 'sakura', 'forest', 'ocean', 'paper'].includes(b.theme) ? b.theme : 'midnight',
        avatar: image(b.avatar), banner: image(b.banner),
        motion: ['off', 'wave', 'sway', 'gust'].includes(b.motion) ? b.motion : 'off',
        angle: Math.min(360, Math.max(0, +b.angle || 0)), power: Math.min(20, Math.max(1, +b.power || 8)) };
      const quiz = (Array.isArray(b.quiz) ? b.quiz : []).slice(0, 20)
        .map(q => ({ q: str(q.q, 150), a: [...new Set((Array.isArray(q.a) ? q.a : []).map(x => str(x, 80)).filter(Boolean))].slice(0, 5) }))
        .filter(q => q.q && q.a.length > 1);
      if (JSON.stringify(quiz) !== JSON.stringify(u.quiz)) { u.quiz = quiz; u.board = []; }
      kv.put('a:' + me, u.page.avatar); kv.put('b:' + me, u.page.banner); store(me, u);
    }
    if (method === 'DELETE') { u.inbox = u.inbox.filter(m => m.id !== name); store(me, u); }
    return { user: me, page: u.page, quiz: u.quiz, inbox: u.inbox };
  }

  const u = /^[a-z0-9_]{3,20}$/.test(name || '') ? load(name) : null;
  if (!u) fail(404, 'No page with that name.');
  if (method === 'GET' && route === 'page') { u.views++; store(name, u); return publicPage(name, u); }
  if (method === 'POST' && route === 'message') {
    if (limited('msg' + ip, 5)) fail(429, 'Slow down a little.');
    const text = str(b.text, 500);
    if (!text) fail(400, 'Write a message first.');
    u.inbox.unshift({ id: id(), from: str(b.from, 30), text, at: Date.now() });
    u.inbox.length = Math.min(u.inbox.length, 200); store(name, u);
    return { ok: true };
  }
  if (method === 'POST' && route === 'quiz') {
    if (limited('quiz' + ip, 10)) fail(429, 'Slow down a little.');
    const who = str(b.who, 24), ans = Array.isArray(b.answers) ? b.answers : [];
    if (!who || !u.quiz.length) fail(400, 'Enter your name first.');
    const score = u.quiz.filter((q, i) => q.a[0] === ans[i]).length, pct = Math.round(100 * score / u.quiz.length);
    const message = pick(u, pct >= 75 ? 'high' : pct >= 40 ? 'mid' : 'low');
    u.board.push({ who, score, total: u.quiz.length });
    u.board.sort((x, y) => y.score - x.score); u.board.length = Math.min(u.board.length, 50); store(name, u);
    return { score, total: u.quiz.length, message, board: u.board.slice(0, 20) };
  }
  fail(404, 'Not found.');
}

// One Durable Object holds all data, so writes never clash.
export class Store extends DurableObject {
  async fetch(req) {
    const reply = (status, data) => Response.json(data, { status, headers: { 'X-Content-Type-Options': 'nosniff' } });
    try {
      const raw = await req.text();
      if (raw.length > 5e6) return reply(413, { error: 'That is too big.' });
      const parts = new URL(req.url).pathname.slice(5).split('/');
      return reply(200, api(this.ctx.storage.kv, req.method, parts, JSON.parse(raw || '{}') || {},
        req.headers.get('Authorization') || '', req.headers.get('CF-Connecting-IP') || 'local'));
    } catch (e) {
      if (!e.code) console.error(e);
      return reply(e.code || 400, { error: e.msg || 'Bad request.' });
    }
  }
}

export default {
  fetch(req, env) {
    if (!new URL(req.url).pathname.startsWith('/api/')) return new Response(page, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    return env.STORE.get(env.STORE.idFromName('main')).fetch(req);
  }
};
