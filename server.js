import { DurableObject } from 'cloudflare:workers';
import crypto from 'node:crypto';
import page from './index.html';

const id = () => crypto.randomBytes(16).toString('hex');
const str = (v, n) => String(v ?? '').trim().slice(0, n);
const hash = (p, salt) => crypto.scryptSync(p, salt, 32).toString('hex');
const image = v => /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(v || '') && v.length < 1.5e6 ? v : '';

const slug = (v, d) => /^[a-z0-9-]{1,24}$/.test(v) ? v : d;
// Free space for future settings from index.html: any small object.
const extra = v => v && typeof v === 'object' && !Array.isArray(v) && JSON.stringify(v).length <= 20000 ? v : {};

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
const shuffled = list => list.map(q => ({ q: q.q, options: [...q.a].sort(() => Math.random() - .5) }));
const cleanQuiz = v => (Array.isArray(v) ? v : []).slice(0, 25)
  .map(q => ({ q: str(q.q, 150), a: [...new Set((Array.isArray(q.a) ? q.a : []).map(x => str(x, 80)).filter(Boolean))].slice(0, 5) }))
  .filter(q => q.q && q.a.length > 1);
const scores = list => (list || []).slice(0, 20).map(e => ({ who: e.who, score: e.score, total: e.total }));
const sealed = u => u.opens > Date.now();
const publicPage = (name, u) => ({ user: name, ...u.page, views: u.views, questions: shuffled(u.quiz), board: scores(u.board),
  vault: shuffled(u.vault || []), tries: scores(u.tries), opens: u.opens || 0, stickers: (u.capsule || []).map(m => m.sticker) });
// The owner never receives capsule messages before the opening time.
const mine = (name, u) => ({ user: name, page: u.page, quiz: u.quiz, inbox: u.inbox, board: u.board, vault: u.vault || [],
  secret: u.secret || '', tries: u.tries || [], opens: u.opens || 0,
  capsule: sealed(u) ? [] : u.capsule || [], sealedCount: sealed(u) ? (u.capsule || []).length : 0 });

function api(kv, method, parts, b, token, ip) {
  const [route, name] = parts;
  const me = /^[0-9a-f]{32}$/.test(token) ? kv.get('s:' + token) : null;
  // Images live under their own keys so no stored value gets too large.
  const load = n => { const u = kv.get('u:' + n); if (u) { u.page.avatar = kv.get('a:' + n) || ''; u.page.banner = kv.get('b:' + n) || ''; u.page.background = kv.get('g:' + n) || ''; } return u; };
  const store = (n, u) => kv.put('u:' + n, { ...u, page: { ...u.page, avatar: '', banner: '', background: '' } });

  if (method === 'POST' && (route === 'signup' || route === 'login')) {
    if (limited('auth' + ip, 10)) fail(429, 'Too many tries. Wait a minute.');
    const n = str(b.user, 20).toLowerCase(), p = String(b.pass || '');
    if (!/^[a-z0-9_.]{3,20}$/.test(n) || n === 'api') fail(400, 'Username: 3-20 letters, numbers, _ or .');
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
      const songs = (Array.isArray(b.songs) ? b.songs : []).filter(x => /^[A-Za-z0-9]{1,20}$/.test(x?.id)).slice(0, 5).map(x => ({ id: x.id, title: str(x.title, 80) }));
      const sp = String(b.spotify || '').match(/open\.spotify\.com\/(?:intl-[a-z]+\/)?(playlist|album|track)\/([A-Za-z0-9]+)/);
      u.page = { songs, spotify: sp ? `https://open.spotify.com/${sp[1]}/${sp[2]}` : '', background: image(b.background),
        effect: slug(b.effect, 'none'),
        accent: /^#[0-9a-f]{6}$/i.test(b.accent) ? b.accent : '',
        name: str(b.name, 30) || me, bio: str(b.bio, 300), links,
        theme: slug(b.theme, 'midnight'),
        avatar: image(b.avatar), banner: image(b.banner),
        motion: slug(b.motion, 'off'),
        extra: extra(b.extra),
        angle: Math.min(360, Math.max(0, +b.angle || 0)), power: Math.min(20, Math.max(1, +b.power || 8)) };
      const quiz = cleanQuiz(b.quiz), vault = cleanQuiz(b.vault).slice(0, 10).map(q => ({ q: q.q, a: q.a.slice(0, 2) }));
      if (JSON.stringify(quiz) !== JSON.stringify(u.quiz)) { u.quiz = quiz; u.board = []; }
      if (JSON.stringify(vault) !== JSON.stringify(u.vault || [])) { u.vault = vault; u.tries = []; }
      u.secret = str(b.secret, 500).replace(/(https?:\/\/|www\.)\S+/gi, '[link removed]');
      // The date is locked while sealed messages are waiting.
      if (!(sealed(u) && u.capsule?.length)) {
        const opens = +b.opens > 0 ? +b.opens : 0;
        if (opens !== (u.opens || 0)) { u.opens = opens; if (opens > Date.now()) u.capsule ||= []; }
      }
      kv.put('a:' + me, u.page.avatar); kv.put('b:' + me, u.page.banner); kv.put('g:' + me, u.page.background); store(me, u);
    }
    if (method === 'DELETE') { for (const k of ['inbox', 'board', 'tries', 'capsule']) u[k] = (u[k] || []).filter(m => m.id !== name); store(me, u); }
    return mine(me, u);
  }

  const u = /^[a-z0-9_.]{3,20}$/.test(name || '') ? load(name) : null;
  if (!u) fail(404, 'No page with that name.');
  if (method === 'GET' && route === 'name') return { name: u.page.name };
  if (method === 'GET' && route === 'page') { u.views++; store(name, u); return publicPage(name, u); }
  if (method === 'POST' && route === 'message') {
    if (limited('msg' + ip, 5)) fail(429, 'Slow down a little.');
    const text = str(b.text, 500);
    if (!text) fail(400, 'Write a message first.');
    u.inbox.unshift({ id: id(), from: str(b.from, 30), text, at: Date.now() });
    u.inbox.length = Math.min(u.inbox.length, 200); store(name, u);
    return { ok: true };
  }
  if (method === 'POST' && route === 'capsule') {
    if (limited('cap' + ip, 5)) fail(429, 'Slow down a little.');
    if (!sealed(u)) fail(400, 'This capsule is closed.');
    const text = str(b.text, 500);
    if (!text) fail(400, 'Write a message first.');
    u.capsule ||= [];
    if (u.capsule.length >= 200) fail(400, 'This capsule is full.');
    u.capsule.push({ id: id(), from: str(b.from, 30), text, song: /^https:\/\//.test(b.song) ? str(b.song, 300) : '', sticker: [...str(b.sticker, 8)].slice(0, 2).join('') || '⭐' });
    store(name, u);
    return { ok: true };
  }
  if (method === 'POST' && route === 'vault') {
    if (limited('vault' + name + ip, 3)) fail(429, 'The vault is jammed. Wait a minute.');
    const who = str(b.who, 24), ans = Array.isArray(b.answers) ? b.answers : [], v = u.vault || [];
    if (!who || !v.length) fail(400, 'Enter your name first.');
    u.tries ||= [];
    if (u.tries.filter(t => t.who.toLowerCase() === who.toLowerCase()).length >= 3) fail(429, 'No tries left for that name.');
    const score = v.filter((q, i) => q.a[0] === ans[i]).length, open = score >= Math.ceil(v.length * .9);
    u.tries.unshift({ id: id(), who, score, total: v.length, picks: ans.slice(0, 10).map(x => str(x, 80)) });
    u.tries.length = Math.min(u.tries.length, 50); store(name, u);
    return { score, total: v.length, open, secret: open ? u.secret : '', tries: scores(u.tries) };
  }
  if (method === 'POST' && route === 'quiz') {
    if (limited('quiz' + ip, 10)) fail(429, 'Slow down a little.');
    const who = str(b.who, 24), ans = Array.isArray(b.answers) ? b.answers : [];
    if (!who || !u.quiz.length) fail(400, 'Enter your name first.');
    const score = u.quiz.filter((q, i) => q.a[0] === ans[i]).length, pct = Math.round(100 * score / u.quiz.length);
    const message = pick(u, pct >= 80 ? 'high' : pct >= 50 ? 'mid' : 'low');
    u.board.push({ id: id(), who, score, total: u.quiz.length, picks: ans.slice(0, 25).map(x => str(x, 80)) });
    u.board.sort((x, y) => y.score - x.score); u.board.length = Math.min(u.board.length, 50); store(name, u);
    return { score, total: u.quiz.length, message, verdict: pct >= 80 ? 'Real friend' : pct >= 50 ? 'Good friend' : 'Fake friend', right: u.quiz.map((q, i) => q.a[0] === ans[i]), board: scores(u.board) };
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
  async fetch(req, env) {
    const url = new URL(req.url), store = env.STORE.get(env.STORE.idFromName('main'));
    if (url.pathname.startsWith('/api/')) return store.fetch(req);
    let html = page;
    // Link previews (Discord and so on) get the profile owner's name.
    const m = url.pathname.match(/^\/([a-z0-9_.]{3,20})$/);
    if (m) {
      const r = await store.fetch(new Request(url.origin + '/api/name/' + m[1]));
      if (r.ok) {
        const title = `${(await r.json()).name} made a website for their profile!`.replace(/[&<>"]/g, c => '&#' + c.charCodeAt(0) + ';');
        html = html.replace('<title>nex.gust</title>', () => `<title>${title}</title><meta property="og:title" content="${title}"><meta property="og:url" content="${url.origin}/${m[1]}"><meta property="og:description" content="Take their quiz and leave them a message.">`);
      }
    }
    return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
  }
};
