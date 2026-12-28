// Run: node server.js   (Node 18+, no installs)
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const DB = path.join(__dirname, 'data.json');
const db = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB)) : { users: {}, sessions: {} };
const save = () => { fs.writeFileSync(DB + '.tmp', JSON.stringify(db)); fs.renameSync(DB + '.tmp', DB); };
const id = () => crypto.randomBytes(16).toString('hex');
const str = (v, n) => String(v ?? '').trim().slice(0, n);
const hash = (p, salt) => crypto.scryptSync(p, salt, 32).toString('hex');
const image = v => /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(v || '') && v.length < 2e6 ? v : '';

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

function api(method, parts, b, token, ip) {
  const [route, name] = parts;
  const me = Object.hasOwn(db.sessions, token) ? db.sessions[token] : null;

  if (method === 'POST' && (route === 'signup' || route === 'login')) {
    if (limited('auth' + ip, 10)) fail(429, 'Too many tries. Wait a minute.');
    const n = str(b.user, 20).toLowerCase(), p = String(b.pass || '');
    if (!/^[a-z0-9_]{3,20}$/.test(n)) fail(400, 'Username: 3-20 letters, numbers or _');
    if (route === 'signup') {
      if (Object.hasOwn(db.users, n)) fail(409, 'That username is taken.');
      if (p.length < 8) fail(400, 'Password needs 8+ characters.');
      const salt = id();
      db.users[n] = { salt, pw: hash(p, salt), views: 0, quiz: [], board: [], inbox: [],
        page: { name: n, bio: '', links: [], theme: 'midnight', avatar: '', banner: '', motion: 'wave', angle: 0, power: 8 } };
    } else if (!Object.hasOwn(db.users, n) || hash(p, db.users[n].salt) !== db.users[n].pw) fail(401, 'Wrong username or password.');
    const t = id(); db.sessions[t] = n; save();
    return { token: t, user: n };
  }

  if (route === 'me') {
    if (!me) fail(401, 'Log in first.');
    const u = db.users[me];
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
      save();
    }
    if (method === 'DELETE') { u.inbox = u.inbox.filter(m => m.id !== name); save(); }
    return { user: me, page: u.page, quiz: u.quiz, inbox: u.inbox };
  }

  if (!Object.hasOwn(db.users, name || '')) fail(404, 'No page with that name.');
  const u = db.users[name];
  if (method === 'GET' && route === 'page') { u.views++; save(); return publicPage(name, u); }
  if (method === 'POST' && route === 'message') {
    if (limited('msg' + ip, 5)) fail(429, 'Slow down a little.');
    const text = str(b.text, 500);
    if (!text) fail(400, 'Write a message first.');
    u.inbox.unshift({ id: id(), from: str(b.from, 30), text, at: Date.now() });
    u.inbox.length = Math.min(u.inbox.length, 200); save();
    return { ok: true };
  }
  if (method === 'POST' && route === 'quiz') {
    if (limited('quiz' + ip, 10)) fail(429, 'Slow down a little.');
    const who = str(b.who, 24), ans = Array.isArray(b.answers) ? b.answers : [];
    if (!who || !u.quiz.length) fail(400, 'Enter your name first.');
    const score = u.quiz.filter((q, i) => q.a[0] === ans[i]).length, pct = Math.round(100 * score / u.quiz.length);
    const message = pick(u, pct >= 75 ? 'high' : pct >= 40 ? 'mid' : 'low');
    u.board.push({ who, score, total: u.quiz.length });
    u.board.sort((x, y) => y.score - x.score); u.board.length = Math.min(u.board.length, 50); save();
    return { score, total: u.quiz.length, message, board: u.board.slice(0, 20) };
  }
  fail(404, 'Not found.');
}

http.createServer((req, res) => {
  const url = req.url.split('?')[0];
  const send = (code, body, type = 'application/json') => { res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff' }); res.end(body); };
  if (!url.startsWith('/api/')) return send(200, fs.readFileSync(path.join(__dirname, 'index.html')), 'text/html; charset=utf-8');
  let raw = '';
  req.on('data', c => { raw += c; if (raw.length > 5e6) req.destroy(); });
  req.on('end', () => {
    try {
      const out = api(req.method, url.slice(5).split('/'), JSON.parse(raw || '{}') || {}, req.headers.authorization || '', req.socket.remoteAddress);
      send(200, JSON.stringify(out));
    } catch (e) { send(e.code || 400, JSON.stringify({ error: e.msg || 'Bad request.' })); }
  });
}).listen(process.env.PORT || 3000, () => console.log('http://localhost:' + (process.env.PORT || 3000)));
