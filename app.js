// Stock Trend Alerts dashboard. Data files are encrypted; each user unlocks the data key with their own password.
const TABS = ['trendStarts', 'trendEnds', 'topBullish', 'watchlist', 'news', 'common', 'sizer', 'trades', 'alerts', 'logins'];
const state = {
  tab: 'trendStarts', date: null, snap: null, prev: null, news: null, dates: [], snapDates: [], newsDates: [],
  sort: {}, newsSort: '', newsSource: '', commonMin: 0, sizer: null, sizerTicker: null, market: false, live: new Map(), hits: new Map(), trades: null, tradeStatus: null, tradeForm: null, showClosed: false, tradesAll: false, tradesError: '', q: '', index: null, user: null, role: null, app: null, backend: null, logins: null,
};
const $ = (s) => document.querySelector(s);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmt = (v, d = 2) => (v === null || v === undefined || v === '' ? '–' : Number(v).toLocaleString('en-IN', { maximumFractionDigits: d }));
const pct = (v) => (v == null ? '–' : `<span class="${v > 0 ? 'up' : v < 0 ? 'down' : ''}">${fmt(v)}%</span>`);
const chart = (t) => `<a href="https://www.tradingview.com/chart/?symbol=NSE:${encodeURIComponent(t)}" target="_blank" rel="noopener">${esc(t)}</a>`;
const when = (iso) => new Date(iso).toLocaleString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });

// ---------- crypto (matches scripts/lib.mjs) ----------
const SESSION_KEY = 'stockDashSession';
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
let dataKey = null;

async function userId(name) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`stock-dash:${name.trim().toLowerCase()}`));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function passwordKey(password, saltB64) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: unb64(saltB64), iterations: 250000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
const gz = (bytes, kind) => new Response(new Blob([bytes]).stream().pipeThrough(kind === 'in' ? new CompressionStream('gzip') : new DecompressionStream('gzip'))).arrayBuffer().then((b) => new Uint8Array(b));
async function openBox(key, box) {
  const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, key, unb64(box.data)));
  return JSON.parse(new TextDecoder().decode(box.z ? await gz(pt, 'out') : pt)); // z: compressed before encryption
}
async function useDataKey(kB64) {
  dataKey = await crypto.subtle.importKey('raw', unb64(kB64), 'AES-GCM', false, ['encrypt', 'decrypt']);
}
const b64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
async function sealBox(obj, zip = false) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  let pt = new TextEncoder().encode(JSON.stringify(obj));
  if (zip) pt = await gz(pt, 'in');
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, dataKey, pt);
  return { enc: 1, ...(zip ? { z: 1 } : {}), iv: b64(iv), data: b64(new Uint8Array(ct)) };
}
// Returns { k, user, role } or null if the username/password is wrong
async function unlock(index, name, password) {
  const id = await userId(name);
  const e = (index.users || []).find((u) => u.id === id);
  if (!e) return null;
  try { return await openBox(await passwordKey(password, e.salt), e); } catch { return null; }
}
async function load(file) {
  const res = await fetch(`data/${file}`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`${file}: ${res.status}`);
  const json = await res.json();
  return json?.enc ? openBox(dataKey, json) : json;
}

// ---------- backends: Sync buttons + login log ----------
const deviceName = () => {
  const ua = navigator.userAgent;
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iPhone/iPad' : /Windows/.test(ua) ? 'Windows' : /Mac OS/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'Unknown';
  const br = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  return `${br} on ${os}`;
};

// On your PC: the local server runs the scripts itself and keeps the login log in logs/logins.jsonl
const localBackend = {
  name: 'local',
  async sync(job, status) {
    status(job === 'all' ? 'Fetching everything… (about 30 seconds)' : 'Fetching… (about 15 seconds)');
    const res = await fetch('api/sync', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ job }) });
    const r = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(r.error || `HTTP ${res.status}`);
    return r.output;
  },
  log: (entry) => fetch('api/log', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(entry) }),
  logins: () => fetch('api/log', { cache: 'no-store' }).then((r) => r.json()),
  readData: (name) => load(`${name}.json`).catch((e) => (/: 404$/.test(e.message) ? null : Promise.reject(e))),
  async writeData(name, obj) {
    const res = await fetch(`api/data/${name}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(await sealBox(obj)) });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `HTTP ${res.status}`);
  },
};

// Online: starts the GitHub Actions workflows and keeps the login log as comments on an issue in the private repo
function githubBackend(app) {
  const LOG_TITLE = 'Dashboard login log';
  const WORKFLOWS = { trends: ['update.yml'], news: ['news.yml'], trades: ['trades.yml'], all: ['news.yml', 'update.yml', 'trades.yml'] };
  const JOURNAL_TITLE = 'Trade journal';
  let journal = null; // { number, updated_at }
  const findJournal = async () => {
    const { data } = await gh(`/issues?state=all&per_page=100&t=${Date.now()}`);
    const i = data.find((x) => x.title === JOURNAL_TITLE && !x.pull_request);
    return i ? { number: i.number, updated_at: i.updated_at, body: i.body || '' } : null;
  };
  const journalBody = (box) => `This issue stores the dashboard's trade journal, encrypted. It is written by the dashboard; please don't edit it.\n<!--trades:${JSON.stringify(box)}-->`;
  const gh = async (p, opts = {}) => {
    const res = await fetch(`https://api.github.com/repos/${app.repo}${p}`, {
      ...opts,
      headers: { Authorization: `Bearer ${app.token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', ...(opts.body ? { 'Content-Type': 'application/json' } : {}) },
    });
    if (!res.ok) throw new Error(`GitHub said ${res.status}: ${(await res.text()).slice(0, 120)}`);
    return { data: res.status === 204 ? null : await res.json(), link: res.headers.get('link') || '' };
  };
  let issueNo = null;
  const logIssue = async () => {
    if (issueNo) return issueNo;
    const { data } = await gh('/issues?state=all&per_page=100');
    issueNo = data.find((i) => i.title === LOG_TITLE && !i.pull_request)?.number;
    if (!issueNo) issueNo = (await gh('/issues', { method: 'POST', body: JSON.stringify({ title: LOG_TITLE, body: 'Each comment is one dashboard sign-in. Written automatically.' }) })).data.number;
    return issueNo;
  };
  return {
    name: 'github',
    async readData(name) {
      if (name !== 'trades') return load(`${name}.json`).catch(() => null); // check results come with the website
      journal = await findJournal();
      const m = journal?.body.match(/<!--trades:(.*?)-->/s);
      return m ? openBox(dataKey, JSON.parse(m[1])) : null;
    },
    async writeData(name, obj) {
      if (name !== 'trades') throw new Error(`can't save ${name}`);
      const body = journalBody(await sealBox(obj, true));
      if (body.length > 65000) throw new Error('The journal is too big to save. Delete some old closed trades.');
      const latest = await findJournal();
      if (latest && (!journal || latest.updated_at !== journal.updated_at)) { const e = new Error('changed elsewhere'); e.conflict = true; throw e; }
      const { data } = latest
        ? await gh(`/issues/${latest.number}`, { method: 'PATCH', body: JSON.stringify({ body }) })
        : await gh('/issues', { method: 'POST', body: JSON.stringify({ title: JOURNAL_TITLE, body }) });
      journal = { number: data.number, updated_at: data.updated_at, body };
    },
    async sync(job, status) {
      const started = Date.now() - 60000; // allow for clock differences
      for (const wf of WORKFLOWS[job]) await gh(`/actions/workflows/${wf}/dispatches`, { method: 'POST', body: JSON.stringify({ ref: app.ref || 'main' }) });
      status('Started. Waiting for GitHub to run it (usually 1–2 minutes)…');
      const until = Date.now() + 12 * 60000;
      while (Date.now() < until) {
        await sleep(10000);
        const runs = (await gh('/actions/runs?event=workflow_dispatch&per_page=10')).data.workflow_runs
          .filter((r) => new Date(r.created_at).getTime() >= started).slice(0, WORKFLOWS[job].length);
        if (runs.length >= WORKFLOWS[job].length && runs.every((r) => r.status === 'completed')) {
          const failed = runs.filter((r) => r.conclusion !== 'success');
          if (failed.length) throw new Error(`${failed.map((r) => r.name).join(', ')} failed. Open the Actions tab on GitHub for details.`);
          return 'Fetched on GitHub.';
        }
        status(`Running on GitHub: ${runs.map((r) => `${r.name} (${r.status.replace('_', ' ')})`).join(', ') || 'queued'}…`);
      }
      throw new Error('GitHub is taking unusually long. Check the Actions tab.');
    },
    async log(entry) {
      const n = await logIssue();
      const body = `**${entry.user}** · ${entry.event} · ${entry.device}\n<!--${JSON.stringify({ ...entry, at: new Date().toISOString() })}-->`;
      await gh(`/issues/${n}/comments`, { method: 'POST', body: JSON.stringify({ body }) });
    },
    async logins() {
      const n = await logIssue();
      const first = await gh(`/issues/${n}/comments?per_page=100`);
      const last = Number(first.link.match(/[?&]page=(\d+)>; rel="last"/)?.[1] || 1);
      let comments = first.data;
      if (last > 1) comments = [...(await gh(`/issues/${n}/comments?per_page=100&page=${last - 1}`)).data, ...(await gh(`/issues/${n}/comments?per_page=100&page=${last}`)).data];
      return comments.map((c) => { try { return JSON.parse(c.body.match(/<!--(.*)-->/s)[1]); } catch { return null; } }).filter(Boolean).reverse();
    },
  };
}

async function detectBackend() {
  try {
    const r = await fetch('api/local', { cache: 'no-store' });
    if (r.ok && (await r.json()).ok) return localBackend;
  } catch { /* not the local server */ }
  return state.app?.repo && state.app?.token ? githubBackend(state.app) : null;
}

// ---------- volume + decision ----------
// A rules-based reading of trend strength, traded volume and price structure, always shown with its reasons.
const DECISIONS = {
  strong: { label: 'Strong setup', cls: 'd-strong', rank: 5 },
  buy: { label: 'Buy setup', cls: 'd-buy', rank: 4 },
  wait: { label: 'Wait for dip', cls: 'd-wait', rank: 3 },
  watch: { label: 'Watch', cls: 'd-watch', rank: 2 },
  avoid: { label: 'Avoid', cls: 'd-avoid', rank: 1 },
};
const fmtVol = (v) => (v == null ? '–' : v >= 1e7 ? `${fmt(v / 1e7, 2)} Cr` : v >= 1e5 ? `${fmt(v / 1e5, 2)} L` : v >= 1e3 ? `${fmt(v / 1e3, 1)} K` : fmt(v, 0));
const relCls = (x) => (x == null ? '' : x >= 1.5 ? 'up' : x < 0.7 ? 'down' : '');

function decide(trend, stockScore, m, trendLabel = 'Trend Score') {
  if (!m) return null;
  const why = [];
  let pts = 0, hard = null;
  const add = (p, kind, text, show = true) => { pts += p; if (show) why.push([kind, text]); };
  const rv = m.relVol;
  // deal-breakers
  if (m.turnoverCr != null && m.turnoverCr < 1) hard = `Only about ₹${fmt(m.turnoverCr, 2)} Cr is traded a day: hard to buy or sell without moving the price.`;
  else if (trend != null && trend < 4) hard = `${trendLabel} ${fmt(trend)} is below 4 (downtrend).`;
  else if (rv >= 1.5 && m.chg < 0 && m.sma50 && m.close < m.sma50) hard = 'Fell below its 50-day average on heavy volume (strong selling).';
  // trend strength
  if (trend >= 8) add(2, 'ok', `Strong ${trendLabel} ${fmt(trend)}.`);
  else if (trend >= 7) add(1, 'ok', `Good ${trendLabel} ${fmt(trend)}.`);
  else if (trend != null && trend < 5) add(-1, 'warn', `Weak ${trendLabel} ${fmt(trend)}.`, !(trend < 4));
  // volume on the latest session
  if (rv == null) why.push(['info', 'Average volume not available.']);
  else if (rv >= 2 && m.chg > 0) add(2, 'ok', `Volume ${fmt(rv, 1)}× its 20-day average on an up day (${pct(m.chg)}): strong buying.`);
  else if (rv >= 1.3 && m.chg > 0) add(1, 'ok', `Volume ${fmt(rv, 1)}× average on an up day (${pct(m.chg)}): buyers are active.`);
  else if (rv >= 1.5 && m.chg < 0) add(-2, 'bad', `Volume ${fmt(rv, 1)}× average on a down day (${pct(m.chg)}): heavy selling.`);
  else if (rv < 0.7 && m.chg > 0) add(-1, 'warn', `Up ${pct(m.chg)} but volume only ${fmt(rv, 1)}× average: the rise has little participation.`);
  else if (rv < 0.7 && m.chg <= 0 && m.sma50 && m.close > m.sma50) why.push(['ok', `Dip of ${pct(m.chg)} on light volume (${fmt(rv, 1)}× average): sellers are not aggressive.`]);
  else if (rv < 0.7) why.push(['info', `Quiet day: volume ${fmt(rv, 1)}× average (day ${pct(m.chg)}).`]);
  else why.push(['info', `Volume ${fmt(rv, 1)}× average: normal (day ${pct(m.chg)}).`]);
  // accumulation / distribution over 10 sessions
  if (m.upDownVol10 >= 1.5) add(1, 'ok', `Last 10 days: ${fmt(m.upDownVol10, 1)}× more volume on up days than down days (buying).`);
  else if (m.upDownVol10 != null && m.upDownVol10 <= 0.67) add(-1, 'warn', 'Last 10 days: more volume on down days than up days (selling).');
  // price structure
  if (m.sma50 && m.close > m.sma20 && m.sma20 > m.sma50) add(1, 'ok', 'Price is above its 20-day and 50-day averages (uptrend).');
  else if (m.sma50 && m.close < m.sma50) add(-1, 'warn', 'Price is below its 50-day average.');
  const offHigh = m.high52 ? (m.close / m.high52 - 1) * 100 : null;
  if (offHigh != null && offHigh >= -5 && rv >= 1.5 && m.chg > 0) add(1, 'ok', `Within ${fmt(-offHigh, 1)}% of its 52-week high on high volume (breakout).`);
  // quality
  if (stockScore >= 65) add(1, 'ok', `High Stock Score ${fmt(stockScore, 1)}.`);
  else if (stockScore != null && stockScore < 35) add(-1, 'warn', `Low Stock Score ${fmt(stockScore, 1)}.`);
  // chasing risk
  const ext = m.sma20 ? (m.close / m.sma20 - 1) * 100 : null;
  const stretched = ext != null && ext > 10;
  if (stretched) why.push(['warn', `Price is ${fmt(ext, 1)}% above its 20-day average: stretched, so buying now means chasing.`]);
  if (m.partial) why.push(['info', "The market was still open when this was fetched, so the day's volume is not final."]);
  let key = hard ? 'avoid' : pts >= 4 ? 'strong' : pts >= 2 ? 'buy' : pts >= -1 ? 'watch' : 'avoid';
  if (stretched && (key === 'strong' || key === 'buy')) key = 'wait';
  if (key === 'avoid' && !hard && trend >= 7) { key = 'watch'; why.push(['info', 'The trend is still good, so this is a stock to watch for a better day rather than avoid.']); }
  if (hard) why.unshift(['bad', hard]);
  return { ...DECISIONS[key], key, pts, why };
}
const decisions = new WeakMap();
function decisionFor(x) {
  if (!x?.mkt) return null;
  if (!decisions.has(x)) {
    const t = x.trendScore ?? x.score ?? null;
    decisions.set(x, decide(t, x.stockScore, x.mkt, x.trendScore != null || x.score == null ? 'Trend Score' : 'Signal Score'));
  }
  return decisions.get(x);
}
const decBadge = (d, attrs = '') => (d ? `<span class="dec ${d.cls}"${attrs}>${d.label}</span>` : '');
const whyList = (d, m) => (d ? `<div class="why"><div class="why-head">${decBadge(d)} <span class="muted small">Volume ${fmtVol(m.vol)} · 20-day avg ${fmtVol(m.avgVol20)} · traded ≈ ₹${fmt(m.turnoverCr, 1)} Cr/day · session ${esc(m.session)}</span></div><ul>${d.why.map(([k, t]) => `<li class="w-${k}">${t}</li>`).join('')}</ul></div>` : '');
const volPills = (i) => (i.mkt ? `<span class="score">Vol <b>${fmtVol(i.mkt.vol)}</b> · <b class="${relCls(i.mkt.relVol)}">${fmt(i.mkt.relVol, 1)}×</b> avg</span>${decBadge(decisionFor(i), ' style="margin-left:8px"')}` : '');
const SORTERS = { vol: (r) => r.mkt?.vol, relVol: (r) => r.mkt?.relVol, decision: (r) => decisionFor(r)?.rank };
const sortVal = (r, key) => (SORTERS[key] ? SORTERS[key](r) : r[key]);

// ---------- tables ----------
const COLUMNS = {
  trend: [
    ['ticker', 'Ticker', (r, isNew) => chart(r.ticker) + (isNew ? '<span class="badge">NEW</span>' : '')],
    ['name', 'Company', (r) => `<span class="name">${esc(r.name)}</span>`],
    ['close', 'Close', (r) => fmt(r.close), 'num'],
    ['score', 'Signal Score', (r) => `<b>${fmt(r.score)}</b>`, 'num'],
    ['stockScore', 'Stock Score', (r) => fmt(r.stockScore), 'num'],
    ['marketCapCr', 'MCap (Cr)', (r) => fmt(r.marketCapCr, 0), 'num'],
    ['daysSinceSignal', 'Days', (r) => fmt(r.daysSinceSignal, 0), 'num'],
    ['priceChangePct', 'Chg %', (r) => pct(r.priceChangePct), 'num'],
    ['vol', 'Volume', (r) => (r.mkt ? `${fmtVol(r.mkt.vol)}<div class="muted small">avg ${fmtVol(r.mkt.avgVol20)}</div>` : '–'), 'num vol-col'],
    ['relVol', 'Vol × avg', (r) => (r.mkt ? `<b class="${relCls(r.mkt.relVol)}">${fmt(r.mkt.relVol, 1)}×</b>` : '–'), 'num vol-col'],
    ['decision', 'Decision', (r) => { const d = decisionFor(r); return d ? `<button type="button" class="dec ${d.cls}" data-why title="Click to see why">${d.label} ▾</button>` : '<span class="muted">–</span>'; }, 'vol-col'],
    ['sentiment', 'Sentiment', (r) => `<span class="badge ${r.sentiment === 'Bullish' ? 'badge-up' : 'badge-down'}">${esc(r.sentiment)}</span>`],
  ],
  watchlist: [
    ['ticker', 'Ticker', (r) => chart(r.ticker)],
    ['name', 'Company', (r) => `<span class="name">${esc(r.name)}</span>`],
    ['trendScore', 'Trend Score', (r) => `<b class="${r.trendScore >= 7 ? 'up' : r.trendScore <= 4 ? 'down' : ''}">${fmt(r.trendScore)}</b>`, 'num'],
    ['stockScore', 'Stock Score', (r) => fmt(r.stockScore), 'num'],
    ['marketCapCr', 'MCap (Cr)', (r) => fmt(r.marketCapCr, 0), 'num'],
    ['priceToEarning', 'P/E', (r) => fmt(r.priceToEarning), 'num'],
    ['returnOver1month', '1M %', (r) => pct(r.returnOver1month), 'num'],
    ['returnOver1year', '1Y %', (r) => pct(r.returnOver1year), 'num'],
    ['status', 'Signal today', (r) =>
      r.trendStartScore != null ? `<span class="badge badge-up">Trend start ${fmt(r.trendStartScore)}</span>`
      : r.trendEndScore != null ? `<span class="badge badge-down">Trend end ${fmt(r.trendEndScore)}</span>` : '<span class="muted">–</span>'],
  ],
};

function rowsFor(tab) {
  let rows = tab === 'watchlist' ? state.snap?.watchlist?.items || [] : state.snap?.[tab] || [];
  if (state.q) {
    const q = state.q.toLowerCase();
    rows = rows.filter((r) => r.ticker.toLowerCase().includes(q) || (r.name || '').toLowerCase().includes(q));
  }
  const sort = state.sort[tab];
  if (sort) {
    rows = [...rows].sort((a, b) => {
      const x = sortVal(a, sort.key), y = sortVal(b, sort.key);
      if (x == null) return 1; if (y == null) return -1;
      return (typeof x === 'number' ? x - y : String(x).localeCompare(String(y))) * sort.dir;
    });
  }
  return rows;
}

// ---------- stocks to watch ----------
const TAG_BADGES = {
  watchlist: '<span class="badge">⭐ Watchlist</span>',
  trendStart: '<span class="badge badge-up">Trend start</span>',
  trendEnd: '<span class="badge badge-down">Trend end</span>',
  topBullish: '<span class="badge badge-up">Top bullish</span>',
};

// Older saved files had a single source at the top level
const SOURCE_SHORT = { s1: 'MC', s2: 'BS', s3: 'Mint', s4: 'CNBC' };
function normalizeNews(n) {
  if (n?.sources) return { ...n, sources: n.sources.map((x) => ({ ...x, label: SOURCE_SHORT[x.key] || x.label })) };
  if (!n) return n;
  return { ...n, sources: n.sections ? [{ key: 's1', label: SOURCE_SHORT.s1, title: n.title, publishedAt: n.publishedAt, sections: n.sections }] : [] };
}
const okSources = (n) => (n?.sources || []).filter((s) => s.sections?.length);
const mtCls = (v) => (v >= 7 ? 'up' : v <= 4 ? 'down' : '');
const scorePills = (i) => (i.ticker ? ` · ${chart(i.ticker)}` : '') +
  (i.trendScore != null ? `<span class="score">Trend Score <b class="${mtCls(i.trendScore)}">${fmt(i.trendScore)}</b></span>` : '') +
  (i.stockScore != null ? `<span class="score">Stock Score <b>${fmt(i.stockScore, 1)}</b></span>` : '') + volPills(i);
const sizeBtn = (t) => (t ? `<div class="size-row"><button type="button" class="btn small" data-size="${esc(t)}">Calculate position size</button></div>` : '');
const tagBadges = (i) => (i.tags || []).map((t) => TAG_BADGES[t]).join('');
const normName = (s) => String(s).toLowerCase().replace(/\([^)]*\)/g, ' ').replace(/&/g, ' and ').replace(/[^a-z0-9 ]/g, ' ')
  .split(/\s+/).filter((w) => w && !['ltd', 'limited', 'the', 'co', 'company', 'corp', 'corporation', 'inc', 'india', 'of', 'and', 'industries', 'ind'].includes(w)).join(' ');

function renderNews() {
  const n = state.news;
  const srcs = okSources(n);
  if (!srcs.length) {
    $('#meta').textContent = '';
    $('#view').innerHTML = '<div class="empty">No "Stocks to Watch" list saved for this date yet. Use <b>Sync stocks to watch</b> to fetch it.</div>';
    return;
  }
  if (!srcs.some((s) => s.key === state.newsSource)) state.newsSource = srcs[0].key;
  const src = srcs.find((s) => s.key === state.newsSource);
  const count = (s) => s.sections.reduce((a, x) => a + x.items.length, 0);
  const missing = (n.sources || []).filter((s) => !s.sections?.length);
  $('#meta').innerHTML = `<b>${esc(src.title || 'Stocks to Watch')}</b>` +
    (src.publishedAt ? ` · published ${when(src.publishedAt)}` : '') +
    (missing.length ? ` · <span class="muted">not available today: ${missing.map((s) => esc(s.label)).join(', ')}</span>` : '') +
    (n.scoresError ? ` · <span class="down">Scores: ${esc(n.scoresError)}</span>` : '') +
    (n.volumeError ? ` · <span class="down">Volume: ${esc(n.volumeError)}</span>` : '');
  const q = state.q.toLowerCase();
  const match = (i) => !q || [i.company, i.ticker, ...i.text].some((t) => (t || '').toLowerCase().includes(q));
  const key = state.newsSort;
  const order = (items) => (key ? [...items].sort((a, b) => (sortVal(b, key) ?? -1) - (sortVal(a, key) ?? -1)) : items);
  const tools = `<div class="pills">${srcs.map((s) => `<button type="button" class="pill${s.key === src.key ? ' active' : ''}" data-source="${esc(s.key)}">${esc(s.label)} <span class="count">${count(s)}</span></button>`).join('')}</div>` +
    `<div class="news-tools"><label class="field">Order <select id="news-sort">${[['', 'As in the article'], ['trendScore', 'Trend Score (high → low)'], ['stockScore', 'Stock Score (high → low)'], ['decision', 'Decision (best first)'], ['relVol', 'Volume vs average (high → low)']]
      .map(([v, l]) => `<option value="${v}"${v === key ? ' selected' : ''}>${l}</option>`).join('')}</select></label>
    <span class="muted">Trend Score: green ≥ 7, red ≤ 4</span></div>`;
  const html = src.sections.map((s) => {
    const items = order(s.items.filter(match));
    if (!items.length && q) return '';
    const withText = items.filter((i) => i.text.length);
    const bare = items.filter((i) => !i.text.length);
    return `<section class="news-sec"><h2>${esc(s.name)} <span class="count">${items.length}</span></h2>` +
      (s.note?.length ? `<p class="muted">${s.note.map(esc).join('<br>')}</p>` : '') +
      withText.map((i) => `<details class="news-item"><summary><b>${esc(i.company)}</b>${scorePills(i)}${tagBadges(i)}` +
        `<span class="preview">${esc(i.text[0].slice(0, 170))}${i.text[0].length > 170 || i.text.length > 1 ? '…' : ''}</span></summary>` +
        `${i.text.map((p) => `<p>${esc(p)}</p>`).join('')}${whyList(decisionFor(i), i.mkt)}${sizeBtn(i.ticker)}</details>`).join('') +
      (bare.length ? `<div class="chips">${bare.map((i) => `<span class="chip">${esc(i.company)}${scorePills(i)}${tagBadges(i)}</span>`).join('')}</div>` : '') +
      '</section>';
  }).join('');
  $('#view').innerHTML = tools + (html || '<div class="empty">No matches.</div>');
}

// ---------- common stocks: mentioned by several sources ----------
function commonGroups(n) {
  const srcs = okSources(n);
  const groups = new Map();
  for (const s of srcs)
    for (const sec of s.sections)
      for (const i of sec.items) {
        const key = i.ticker || `name:${normName(i.company)}`;
        const g = groups.get(key) || { key, ticker: i.ticker || null, company: i.company, item: i, tags: new Set(), mentions: [] };
        (i.tags || []).forEach((t) => g.tags.add(t));
        if (!g.mentions.some((m) => m.source.key === s.key && m.section === sec.name && m.item === i)) g.mentions.push({ source: s, section: sec.name, item: i });
        if ((i.trendScore != null && g.item.trendScore == null) || (i.mkt && !g.item.mkt)) g.item = i;
        groups.set(key, g);
      }
  for (const g of groups.values()) g.sourceCount = new Set(g.mentions.map((m) => m.source.key)).size;
  return { srcs, groups: [...groups.values()] };
}

function renderCommon() {
  const n = state.news;
  const { srcs, groups } = commonGroups(n);
  if (srcs.length < 2) {
    $('#meta').textContent = '';
    $('#view').innerHTML = `<div class="empty">${srcs.length ? 'Only one source is available for this date, so there is nothing to compare.' : 'No "Stocks to Watch" list saved for this date yet. Use <b>Sync stocks to watch</b> to fetch it.'}</div>`;
    return;
  }
  const min = Math.min(state.commonMin || srcs.length, srcs.length);
  const q = state.q.toLowerCase();
  const rows = groups.filter((g) => g.sourceCount >= min)
    .filter((g) => !q || [g.company, g.ticker, ...g.mentions.flatMap((m) => m.item.text)].some((t) => (t || '').toLowerCase().includes(q)))
    .sort((a, b) => b.sourceCount - a.sourceCount || (b.item.trendScore ?? -1) - (a.item.trendScore ?? -1));
  $('#meta').innerHTML = `Stocks that several news sources picked for today. Click a stock to read what each source says.` +
    (n.scoresError ? ` · <span class="down">Scores: ${esc(n.scoresError)}</span>` : '');
  const options = [];
  for (let k = srcs.length; k >= 2; k--) options.push([k, k === srcs.length ? `All ${k} sources` : `At least ${k} sources`]);
  const tools = `<div class="news-tools"><label class="field">Mentioned in <select id="common-min">${options
    .map(([v, l]) => `<option value="${v}"${v === min ? ' selected' : ''}>${l}</option>`).join('')}</select></label>
    <span class="muted">${rows.length} stock${rows.length === 1 ? '' : 's'} · sorted by number of sources, then Trend Score</span></div>`;
  const body = rows.map((g) => {
    const bySource = srcs.map((s) => ({ s, ms: g.mentions.filter((m) => m.source.key === s.key) })).filter((x) => x.ms.length);
    return `<details class="news-item common-item"><summary>` +
      `<span class="src-count${g.sourceCount === srcs.length ? ' all' : ''}">${g.sourceCount}/${srcs.length}</span>` +
      `<b>${esc(g.company)}</b>${scorePills({ ...g.item, ticker: g.ticker })}${[...g.tags].map((t) => TAG_BADGES[t]).join('')}` +
      `<span class="preview">${bySource.map((x) => esc(x.s.label)).join(' · ')} · click to read all news</span></summary>` +
      bySource.map(({ s, ms }) => `<div class="src-block"><div class="src-label">${esc(s.label)}${ms.map((m) => `<span class="muted"> · ${esc(m.section)}</span>`).join('')}</div>` +
        ms.map((m) => (m.item.text.length ? m.item.text.map((p) => `<p>${esc(p)}</p>`).join('') : '<p class="muted">Listed without details.</p>')).join('') + '</div>').join('') +
      whyList(decisionFor(g.item), g.item.mkt) + sizeBtn(g.ticker) + '</details>';
  }).join('');
  $('#view').innerHTML = tools + (body || `<div class="empty">No stock is mentioned by ${min === srcs.length ? `all ${min}` : `at least ${min}`} sources on this date.</div>`);
}

// ---------- position size calculator ----------
// ---------- live prices (Position Size) ----------
// The market data site doesn't allow calls straight from a web page, so the local server passes them on.
// NSE stocks are shown without the ".NS" suffix so they match the tickers in the lists; BSE ones keep ".BO".
const toTicker = (sym) => (sym.endsWith('.NS') ? sym.slice(0, -3) : sym);
const toSymbol = (t) => state.hits.get(t)?.symbol || (/\.(NS|BO)$/.test(t) ? t : `${t}.NS`);
let searchSeq = 0, liveSeq = 0, searchTimer = null, liveTimer = null;

async function searchStocks(q) {
  const res = await fetch(`api/quotes/search?q=${encodeURIComponent(q)}`);
  if (!res.ok) throw new Error(`search failed (HTTP ${res.status})`);
  return ((await res.json()).quotes || [])
    .filter((x) => x.quoteType === 'EQUITY' && /\.(NS|BO)$/.test(x.symbol || ''))
    .map((x) => ({ ticker: toTicker(x.symbol), symbol: x.symbol, name: x.longname || x.shortname || '', exch: x.symbol.endsWith('.NS') ? 'NSE' : 'BSE' }));
}

async function fetchLive(ticker) {
  const res = await fetch(`api/quotes/chart?symbol=${encodeURIComponent(toSymbol(ticker))}`);
  const j = await res.json().catch(() => ({}));
  const r = j.chart?.result?.[0];
  if (!res.ok || !r?.meta?.regularMarketPrice) throw new Error(j.chart?.error?.description || 'no price found for this ticker');
  const m = r.meta, q = r.indicators?.quote?.[0] || {};
  const bars = (r.timestamp || []).map((t, i) => ({ h: q.high?.[i], l: q.low?.[i], c: q.close?.[i] })).filter((b) => b.h != null && b.l != null && b.c != null);
  const price = m.regularMarketPrice;
  const prev = bars.length >= 2 ? bars[bars.length - 2].c : null;
  // Average True Range over 14 days: how much the stock typically moves in a day
  const tr = bars.slice(1).map((b, i) => Math.max(b.h - b.l, Math.abs(b.h - bars[i].c), Math.abs(b.l - bars[i].c)));
  const atr = tr.length >= 14 ? tr.slice(-14).reduce((a, b) => a + b, 0) / 14 : null;
  const low20 = bars.length >= 20 ? Math.min(...bars.slice(-20).map((b) => b.l)) : null;
  return {
    ticker, symbol: m.symbol, name: m.longName || m.shortName || '', exch: m.fullExchangeName || '', price, prev,
    change: prev ? ((price - prev) / prev) * 100 : null, at: m.regularMarketTime ? new Date(m.regularMarketTime * 1000) : null,
    high52: m.fiftyTwoWeekHigh, low52: m.fiftyTwoWeekLow, atr, low20,
  };
}

// While typing: suggest matching stocks from the whole market (debounced)
function suggestStocks(q) {
  clearTimeout(searchTimer);
  if (!state.market || q.length < 2) return;
  searchTimer = setTimeout(async () => {
    const seq = ++searchSeq;
    try {
      const hits = await searchStocks(q);
      if (seq !== searchSeq) return;
      for (const h of hits) state.hits.set(h.ticker, h);
      const known = sizerUniverse();
      const list = $('#sz-stocks');
      if (!list) return;
      const extra = hits.filter((h) => !known.has(h.ticker))
        .map((h) => `<option value="${esc(h.ticker)}">${esc(h.name)} · ${h.exch}</option>`).join('');
      list.innerHTML = sizerOptions(known) + extra;
      if (state.hits.has(q.toUpperCase())) loadLive(q.toUpperCase());
    } catch (e) { console.warn('stock search:', e.message); }
  }, 250);
}

// Once a ticker is chosen: get its live price and fill in the entry price
function loadLive(ticker, { fillEntry = true } = {}) {
  clearTimeout(liveTimer);
  if (!state.market || !ticker) return;
  liveTimer = setTimeout(async () => {
    const seq = ++liveSeq;
    const cached = state.live.get(ticker);
    if (cached && !cached.error && Date.now() - cached.fetched < 60000) return;
    state.live.set(ticker, { loading: true });
    if (state.sizer?.ticker === ticker) updateSizer();
    let d;
    try { d = { ...(await fetchLive(ticker)), fetched: Date.now() }; } catch (e) { d = { error: e.message, fetched: Date.now() }; }
    state.live.set(ticker, d);
    if (seq !== liveSeq || state.tab !== 'sizer' || state.sizer?.ticker !== ticker) return;
    if (fillEntry && d.price) { const v = String(Number(d.price.toFixed(2))); $('#sz-entry').value = v; state.sizer.entry = v; }
    updateSizer();
  }, 200);
}

function liveInfo(ticker) {
  const d = state.live.get(ticker);
  if (!state.market || !ticker) return '';
  if (!d || d.loading) return '<div class="live muted small">Fetching live price…</div>';
  if (d.error) return `<div class="live muted small">Live price not available (${esc(d.error)}). Check the ticker, or type the price yourself.</div>`;
  const time = d.at ? d.at.toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : '';
  const chg = d.change != null ? ` <span class="${d.change >= 0 ? 'up' : 'down'}">${d.change >= 0 ? '+' : ''}${fmt(d.change, 2)}%</span>` : '';
  const stops = [];
  if (d.low20 && d.low20 < d.price) { const v = d.low20 * 0.995; stops.push([v, `Below 20-day low ${rupees(v, 2)} (${fmt((1 - v / d.price) * 100, 1)}%)`]); }
  if (d.atr) { const v = d.price - 2 * d.atr; stops.push([v, `2 × daily range ${rupees(v, 2)} (${fmt((1 - v / d.price) * 100, 1)}%)`]); }
  return `<div class="live">
      <div><span class="live-dot"></span><b>Live ${rupees(d.price, 2)}</b>${chg} <span class="muted small">· ${esc(d.exch)} · ${esc(time)}</span>
        <button type="button" class="linkbtn" data-refresh-live="${esc(ticker)}">Refresh</button></div>
      <div class="muted small">52-week range ${rupees(d.low52, 2)} – ${rupees(d.high52, 2)}${d.atr ? ` · typical daily move ${rupees(d.atr, 2)} (${fmt((d.atr / d.price) * 100, 1)}%)` : ''}</div>
      ${stops.length ? `<div class="stop-ideas"><span class="muted small">Stop-loss ideas:</span>${stops.map(([v, t]) => `<button type="button" class="chip" data-usestop="${v.toFixed(2)}">${esc(t)}</button>`).join('')}</div>` : ''}
    </div>`;
}

// Risk-based sizing: shares = (capital × risk%) ÷ (loss per share at the stop-loss), capped by a maximum
// position size and the cash available, and scaled down when the Trend Score is weak.
const SIZER_KEY = 'stockDashSizer';
const SIZER_DEFAULTS = { capital: 500000, risk: 1, maxpos: 20, slmode: 'pct', slpct: 8, adjust: true, split: false, charges: 0.1 };
const sizerSettings = () => {
  try { return { ...SIZER_DEFAULTS, ...JSON.parse(localStorage.getItem(SIZER_KEY) || '{}') }; } catch { return { ...SIZER_DEFAULTS }; }
};
const saveSizer = (s) => { try { localStorage.setItem(SIZER_KEY, JSON.stringify(s)); } catch { /* private mode */ } };
const rupees = (v, d = 0) => `${v < 0 ? '-' : ''}₹${Math.abs(Number(v)).toLocaleString('en-IN', { maximumFractionDigits: d, minimumFractionDigits: d })}`;

// Every stock the dashboard knows about for the selected date, with its latest price and scores
function sizerUniverse() {
  const u = new Map();
  const put = (ticker, data, where) => {
    if (!ticker) return;
    const s = u.get(ticker) || { ticker, name: '', price: null, trendScore: null, stockScore: null, where: new Set() };
    s.name ||= data.name || data.company || '';
    s.price ??= data.price ?? data.close ?? null;
    s.trendScore ??= data.trendScore ?? null;
    s.stockScore ??= data.stockScore ?? null;
    s.mkt ??= data.mkt ?? null;
    s.score ??= data.score ?? null;
    if (where) s.where.add(where);
    u.set(ticker, s);
  };
  // fresher prices first: watchlist and stocks-to-watch prices come straight from the price feed
  for (const w of state.snap?.watchlist?.items || []) put(w.ticker, w, 'Watchlist');
  if (state.news) {
    const { srcs, groups } = commonGroups(state.news);
    for (const g of groups) put(g.ticker, { ...g.item, company: g.company }, g.sourceCount === srcs.length && srcs.length > 1 ? `In all ${srcs.length} sources` : 'Stocks to Watch');
  }
  for (const r of state.snap?.trendStarts || []) put(r.ticker, r, 'Trend start');
  for (const r of state.snap?.topBullish || []) put(r.ticker, r, 'Top bullish');
  for (const r of state.snap?.trendEnds || []) put(r.ticker, r, 'Trend end');
  return u;
}

// Trend Score → share of the normal risk to take
function scoreFactor(ts) {
  if (ts == null) return { f: 0.5, note: 'No Trend Score available, so half the normal risk is used.' };
  if (ts >= 8) return { f: 1, note: `Trend Score ${fmt(ts)} is strong (8+), so the full risk is used.` };
  if (ts >= 7) return { f: 0.75, note: `Trend Score ${fmt(ts)} is good (7–8), so 75% of the normal risk is used.` };
  if (ts >= 5) return { f: 0.5, note: `Trend Score ${fmt(ts)} is neutral (5–7), so half the normal risk is used.` };
  if (ts >= 4) return { f: 0.25, note: `Trend Score ${fmt(ts)} is weak (4–5), so only 25% of the normal risk is used.` };
  return { f: 0, note: `Trend Score ${fmt(ts)} is below 4 (downtrend). The rules say don't buy.` };
}

function computeSize(p, stock) {
  const out = { warnings: [], steps: [] };
  const entry = Number(p.entry), capital = Number(p.capital), riskPct = Number(p.risk), maxPos = Number(p.maxpos);
  if (!(entry > 0) || !(capital > 0) || !(riskPct > 0) || !(maxPos > 0)) return { ...out, incomplete: true };
  const stop = p.slmode === 'price' ? Number(p.slprice) : entry * (1 - Number(p.slpct) / 100);
  if (!(stop > 0) || stop >= entry) return { ...out, incomplete: true, error: 'The stop-loss must be below the entry price.' };
  const stopPct = ((entry - stop) / entry) * 100;
  const chargeRate = Number(p.charges) / 100;
  const perShareRisk = entry - stop + (entry + stop) * chargeRate; // price drop + charges on both sides
  const sf = p.adjust ? scoreFactor(stock?.trendScore) : { f: 1, note: '' };
  const riskBudget = capital * (riskPct / 100) * sf.f;
  const qtyRisk = Math.floor(riskBudget / perShareRisk);
  const qtyCap = Math.floor((capital * (maxPos / 100)) / (entry * (1 + chargeRate)));
  const qty = Math.max(0, Math.min(qtyRisk, qtyCap));
  const limitedBy = qtyCap < qtyRisk ? 'cap' : 'risk';
  Object.assign(out, { entry, stop, stopPct, perShareRisk, riskBudget, qtyRisk, qtyCap, qty, limitedBy, factor: sf });
  out.cost = qty * entry;
  out.costPct = (out.cost / capital) * 100;
  out.maxLoss = qty * perShareRisk;
  out.maxLossPct = (out.maxLoss / capital) * 100;
  const R = entry - stop;
  out.t2 = entry + 2 * R;
  out.t3 = entry + 3 * R;
  out.target = Number(p.target) > entry ? Number(p.target) : null;
  if (out.target) out.rr = (out.target - entry) / R;
  if (p.split && qty >= 2) {
    out.first = Math.ceil(qty / 2);
    out.second = qty - out.first;
    out.addAbove = entry + R; // add once the stock is up by one "R"
    out.stopAfterAdd = entry; // and then move the stop to break-even
  }

  out.steps.push(`Risk budget: ${rupees(capital)} × ${fmt(riskPct)}%${sf.f !== 1 ? ` × ${Math.round(sf.f * 100)}% (Trend Score adjustment)` : ''} = <b>${rupees(riskBudget)}</b>. That is the most this trade may lose.`);
  out.steps.push(`Stop-loss at ${rupees(stop, 2)} (${fmt(stopPct, 1)}% below entry). Loss per share incl. ~${fmt(p.charges)}% charges each side: <b>${rupees(perShareRisk, 2)}</b>.`);
  out.steps.push(`By the risk rule: ${rupees(riskBudget)} ÷ ${rupees(perShareRisk, 2)} = <b>${qtyRisk.toLocaleString('en-IN')} shares</b>.`);
  out.steps.push(`By the position cap (${fmt(maxPos)}% of capital = ${rupees(capital * maxPos / 100)}): <b>${qtyCap.toLocaleString('en-IN')} shares</b>.`);
  out.steps.push(`The smaller of the two is used: <b>${qty.toLocaleString('en-IN')} shares</b>${limitedBy === 'cap' ? ' (the position cap is the limit, so you risk less than your full budget)' : ''}.`);

  if (p.adjust && sf.f === 0) out.warnings.push(['bad', sf.note]);
  else if (p.adjust && sf.note) out.warnings.push([sf.f >= 0.75 ? 'ok' : 'warn', sf.note]);
  if (stopPct > 15) out.warnings.push(['warn', `A ${fmt(stopPct, 1)}% stop is wide. Wide stops force a small position; consider waiting for a tighter entry near support.`]);
  if (stopPct < 2) out.warnings.push(['warn', `A ${fmt(stopPct, 1)}% stop is very tight; normal daily moves may hit it.`]);
  if (out.target && out.rr < 2) out.warnings.push(['warn', `Your target gives only ${fmt(out.rr, 1)} : 1 reward-to-risk. Aim for at least 2 : 1.`]);
  if (out.target && out.rr >= 2) out.warnings.push(['ok', `Your target gives ${fmt(out.rr, 1)} : 1 reward-to-risk.`]);
  if (stock?.where?.has('Trend end')) out.warnings.push(['bad', 'This stock is in today\'s Trend Ends list (trend turning down).']);
  if (riskPct > 2) out.warnings.push(['warn', `Risking ${fmt(riskPct)}% per trade is aggressive. Most professionals risk 0.5–2%.`]);
  if (qty === 0 && sf.f > 0) out.warnings.push(['warn', 'Not even one share fits the rules. Increase capital or risk %, or use a closer stop-loss.']);
  return out;
}

const sizerOptions = (u) => [...u.values()].sort((a, b) => a.ticker.localeCompare(b.ticker))
  .map((s) => `<option value="${esc(s.ticker)}">${esc(s.name)}${s.price ? ` · ${rupees(s.price, 2)}` : ''}</option>`).join('');

function renderSizer() {
  const p = { ...sizerSettings(), ...(state.sizer || {}) };
  const u = sizerUniverse();
  if (state.sizerTicker && u.has(state.sizerTicker) && p.ticker !== state.sizerTicker) {
    p.ticker = state.sizerTicker;
    p.entry = u.get(state.sizerTicker).price ?? '';
    p.target = '';
  }
  state.sizerTicker = null;
  state.sizer = p;
  $('#meta').innerHTML = 'Works out how many shares to buy so that, if the stop-loss is hit, you lose only a small, fixed part of your capital.';
  const opts = sizerOptions(u);
  const num = (id, label, value, attrs = '') => `<label class="field-col">${label}<input id="${id}" type="number" inputmode="decimal" value="${esc(value ?? '')}" ${attrs} /></label>`;
  $('#view').innerHTML = `<div class="sizer">
    <form class="sizer-form card" autocomplete="off" onsubmit="return false">
      <h3>Stock</h3>
      <label class="field-col">Ticker <input id="sz-ticker" list="sz-stocks" placeholder="${state.market ? 'Search any NSE/BSE stock, e.g. BEL or Bharat Elec' : 'Type or pick, e.g. BEL'}" value="${esc(p.ticker || '')}" autocapitalize="characters" /></label>
      <datalist id="sz-stocks">${opts}</datalist>
      <div id="sz-stockinfo" class="stockinfo"></div>
      <div class="grid2">
        ${num('sz-entry', 'Entry price (₹)', p.entry, 'min="0" step="0.05"')}
        ${num('sz-target', 'Target price (₹, optional)', p.target, 'min="0" step="0.05"')}
      </div>
      <h3>Stop-loss</h3>
      <div class="seg"><label><input type="radio" name="sz-slmode" value="pct"${p.slmode !== 'price' ? ' checked' : ''} /> % below entry</label><label><input type="radio" name="sz-slmode" value="price"${p.slmode === 'price' ? ' checked' : ''} /> Price</label></div>
      <div class="grid2">
        ${num('sz-slpct', 'Stop-loss %', p.slpct, `min="0.5" max="50" step="0.5"${p.slmode === 'price' ? ' disabled' : ''}`)}
        ${num('sz-slprice', 'Stop-loss price (₹)', p.slprice, `min="0" step="0.05"${p.slmode !== 'price' ? ' disabled' : ''}`)}
      </div>
      <h3>Your money and rules</h3>
      <div class="grid2">
        ${num('sz-capital', 'Total trading capital (₹)', p.capital, 'min="0" step="1000"')}
        ${num('sz-risk', 'Risk per trade (% of capital)', p.risk, 'min="0.1" max="10" step="0.25"')}
        ${num('sz-maxpos', 'Max in one stock (% of capital)', p.maxpos, 'min="1" max="100" step="1"')}
        ${num('sz-charges', 'Charges each side (%)', p.charges, 'min="0" max="2" step="0.05"')}
      </div>
      <label class="check"><input id="sz-adjust" type="checkbox"${p.adjust ? ' checked' : ''} /> Adjust size by Trend Score</label>
      <label class="check"><input id="sz-split" type="checkbox"${p.split ? ' checked' : ''} /> Split into two buys (add only when the trade works)</label>
      <p class="muted small">Your settings are remembered on this device.</p>
    </form>
    <div id="sz-result" class="sizer-result"></div>
  </div>`;
  updateSizer();
  if (p.ticker) loadLive(p.ticker, { fillEntry: true });
}

function readSizerForm() {
  const v = (id) => $(`#${id}`)?.value ?? '';
  const mode = document.querySelector('input[name="sz-slmode"]:checked')?.value || 'pct';
  return {
    ticker: v('sz-ticker').trim().toUpperCase(), entry: v('sz-entry'), target: v('sz-target'), slmode: mode, slpct: v('sz-slpct'), slprice: v('sz-slprice'),
    capital: v('sz-capital'), risk: v('sz-risk'), maxpos: v('sz-maxpos'), charges: v('sz-charges'),
    adjust: !!$('#sz-adjust')?.checked, split: !!$('#sz-split')?.checked,
  };
}

function updateSizer() {
  const p = state.sizer;
  const stock = sizerUniverse().get(p.ticker);
  const live = state.live.get(p.ticker);
  const liveName = live?.name || state.hits.get(p.ticker)?.name;
  $('#sz-stockinfo').innerHTML = stock
    ? `<b>${esc(stock.name || stock.ticker)}</b>${stock.price && !live?.price ? ` · last price ${rupees(stock.price, 2)}` : ''}` +
      (stock.trendScore != null ? `<span class="score">Trend Score <b class="${mtCls(stock.trendScore)}">${fmt(stock.trendScore)}</b></span>` : '') +
      (stock.stockScore != null ? `<span class="score">Stock Score <b>${fmt(stock.stockScore, 1)}</b></span>` : '') +
      `<div class="muted small">${[...stock.where].map(esc).join(' · ')}</div>` + (stock.mkt ? whyList(decide(stock.trendScore ?? stock.score, stock.stockScore, stock.mkt, stock.trendScore != null ? 'Trend Score' : 'Signal Score'), stock.mkt) : '') + liveInfo(p.ticker)
    : p.ticker
      ? `${liveName ? `<b>${esc(liveName)}</b> ` : ''}<span class="muted small">Not in today's lists, so no Trend Score: ${p.adjust ? 'half the normal risk is used' : 'the full risk is used'}.${state.market ? '' : ' Enter the price yourself.'}</span>` + liveInfo(p.ticker)
      : `<span class="muted small">${state.market ? 'Search any listed stock: the live price is filled in, and scores are shown if it is in today\'s lists.' : 'Pick a stock from today\'s lists to fill in its price and scores.'}</span>`;
  const r = computeSize(p, stock);
  const el = $('#sz-result');
  if (r.incomplete) {
    el.innerHTML = `<div class="card empty-card">${r.error ? `<span class="down">${esc(r.error)}</span>` : 'Enter an entry price, your capital and risk to see how many shares to buy.'}</div>`;
    return;
  }
  const warn = r.warnings.map(([k, t]) => `<li class="w-${k}">${esc(t)}</li>`).join('');
  el.innerHTML = `<div class="card result-card${r.qty === 0 ? ' zero' : ''}">
      <div class="result-label">Suggested quantity</div>
      <div class="result-qty">${r.qty.toLocaleString('en-IN')} <span>shares</span></div>
      <div class="result-sub">${rupees(r.cost)} · ${fmt(r.costPct, 1)}% of your capital</div>
      <div class="kpis">
        <div><span>Stop-loss</span><b>${rupees(r.stop, 2)}</b><small>${fmt(r.stopPct, 1)}% below entry</small></div>
        <div><span>Max loss at stop</span><b class="down">${rupees(r.maxLoss)}</b><small>${fmt(r.maxLossPct, 2)}% of capital</small></div>
        <div><span>Target 2R</span><b class="up">${rupees(r.t2, 2)}</b><small>+${rupees(r.qty * (r.t2 - r.entry))}</small></div>
        <div><span>Target 3R</span><b class="up">${rupees(r.t3, 2)}</b><small>+${rupees(r.qty * (r.t3 - r.entry))}</small></div>
        ${r.target ? `<div><span>Your target</span><b class="up">${rupees(r.target, 2)}</b><small>${fmt(r.rr, 1)} : 1 · +${rupees(r.qty * (r.target - r.entry))}</small></div>` : ''}
      </div>
      ${r.first ? `<div class="plan"><b>Buy plan</b><ol>
        <li>Buy <b>${r.first.toLocaleString('en-IN')}</b> shares now at about ${rupees(r.entry, 2)}, with the stop-loss at ${rupees(r.stop, 2)}.</li>
        <li>Buy the other <b>${r.second.toLocaleString('en-IN')}</b> only if the price rises to ${rupees(r.addAbove, 2)} or more (one "R" in profit). Then move the stop for all shares up to ${rupees(r.stopAfterAdd, 2)} (your entry), so the trade can't turn into a loss on the first part.</li>
      </ol></div>` : ''}
    </div>
    ${r.qty > 0 && canSaveTrades() ? `<div class="save-trade"><button type="button" class="btn primary" data-save-trade>Save as trade</button><span class="muted small">After you buy: saves it to the Trades tab and turns on exit alerts.</span></div>` : ''}
    ${warn ? `<ul class="card warnings">${warn}</ul>` : ''}
    <details class="card how"><summary>How this number was worked out</summary><ol>${r.steps.map((s) => `<li>${s}</li>`).join('')}</ol></details>
    <p class="muted small disclaimer">A risk-management calculator for education, not investment advice. Prices may be delayed by a few minutes; check the live price before you place an order. Your decision and responsibility.</p>`;
}

function saveFromSizer() {
  const p = state.sizer;
  const r = computeSize(p, sizerUniverse().get(p.ticker));
  if (r.incomplete || !r.qty) return;
  state.tradeForm = { kind: 'new', values: {
    ticker: p.ticker, date: istToday(), qty: r.first || r.qty, price: r.entry, stop: Number(r.stop.toFixed(2)), target: r.target || '',
    addQty: r.first ? r.second : '', addAbove: r.first ? Number(r.addAbove.toFixed(2)) : '', notes: '' } };
  state.tab = 'trades'; location.hash = 'trades';
  render();
  window.scrollTo?.(0, 0);
}

function onSizerInput(e) {
  if (!e.target.closest('.sizer-form')) return;
  const before = state.sizer?.ticker;
  state.sizer = readSizerForm();
  // picking a stock fills in its latest price
  if (e.target.id === 'sz-ticker' && state.sizer.ticker !== before) {
    const t = state.sizer.ticker;
    const s = sizerUniverse().get(t);
    if (s?.price) { $('#sz-entry').value = s.price; state.sizer.entry = String(s.price); }
    const live = state.live.get(t);
    if (live?.price) { const v = String(Number(live.price.toFixed(2))); $('#sz-entry').value = v; state.sizer.entry = v; }
    if (e.type === 'input') suggestStocks(t);
    if (s || state.hits.has(t) || e.type === 'change') loadLive(t);
  } else if (e.target.id === 'sz-ticker' && e.type === 'change' && state.sizer.ticker) {
    loadLive(state.sizer.ticker);
  }
  if (e.target.name === 'sz-slmode') {
    $('#sz-slpct').disabled = state.sizer.slmode === 'price';
    $('#sz-slprice').disabled = state.sizer.slmode !== 'price';
    if (state.sizer.slmode === 'price' && !state.sizer.slprice && Number(state.sizer.entry) > 0) {
      const sp = (Number(state.sizer.entry) * (1 - Number(state.sizer.slpct || 8) / 100)).toFixed(2);
      $('#sz-slprice').value = sp; state.sizer.slprice = sp;
    }
  }
  const { ticker, entry, target, slprice, ...keep } = state.sizer; // remember rules, not the trade
  saveSizer(keep);
  updateSizer();
}

// ---------- trade journal ----------
// Trades are saved in data/trades.json (encrypted with the data key, like everything else). The exit-check job
// (scripts/trades.mjs) reads them, checks prices and writes data/trade-status.json with the alerts it sent.
const tsum = (a, f) => (a || []).reduce((s, x) => s + f(x), 0);
const tOpenQty = (t) => tsum(t.buys, (b) => b.qty) - tsum(t.exits, (x) => x.qty);
const tAvgEntry = (t) => tsum(t.buys, (b) => b.qty * b.price) / tsum(t.buys, (b) => b.qty);
const tAvgExit = (t) => (t.exits?.length ? tsum(t.exits, (x) => x.qty * x.price) / tsum(t.exits, (x) => x.qty) : null);
const tR = (t) => t.buys[0].price - t.initialStop; // risk per share at the start = "1R"
const tRealised = (t) => tsum(t.exits, (x) => x.qty * (x.price - tAvgEntry(t)));
const istToday = () => new Date(Date.now() + 5.5 * 3600e3).toISOString().slice(0, 10);
const daysFrom = (a, b = istToday()) => Math.max(0, Math.round((new Date(b) - new Date(a)) / 864e5));
const newId = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const canSaveTrades = () => !!state.backend?.writeData;
const myTrades = () => (state.trades?.trades || []).filter((t) => state.tradesAll || !t.user || t.user === state.user);
const tradeStatus = (t) => state.tradeStatus?.items?.[t.id] || null;
function tradePrice(t) {
  const live = state.live.get(t.ticker);
  if (live?.price) return { price: live.price, chg: live.change, src: 'live' };
  const st = tradeStatus(t);
  return st?.price ? { price: st.price, chg: st.chg, src: 'checked' } : { price: null };
}

async function loadTrades() {
  const read = (n) => (state.backend?.readData ? state.backend.readData(n) : load(`${n}.json`).catch(() => null));
  try { state.trades = (await read('trades')) || { v: 1, trades: [] }; } catch (e) { state.trades = { v: 1, trades: [] }; state.tradesError = e.message; }
  try { state.tradeStatus = await read('trade-status'); } catch { state.tradeStatus = null; }
}

// Applies a change to the latest copy of the journal and saves it (retries if it was changed elsewhere meanwhile)
async function saveTrades(mutate, note) {
  if (!canSaveTrades()) throw new Error('Saving trades needs the local server, or a sync token on the website (see README).');
  for (let attempt = 0; attempt < 3; attempt++) {
    const cur = attempt === 0 && state.trades ? state.trades : (await state.backend.readData('trades')) || { v: 1, trades: [] };
    const next = structuredClone(cur);
    next.trades ||= [];
    mutate(next);
    next.updatedAt = new Date().toISOString();
    try {
      await state.backend.writeData('trades', next, note);
      state.trades = next;
      return;
    } catch (e) {
      if (!e.conflict) throw e;
    }
  }
  throw new Error('The journal was changed somewhere else at the same time. Reload the page and try again.');
}
const withTrade = (id, fn) => (book) => { const t = book.trades.find((x) => x.id === id); if (!t) throw new Error('That trade no longer exists.'); fn(t, book); };

// What to do now, from the plan and the latest price
function nextStep(t, price, st) {
  const R = tR(t), e0 = t.buys[0].price, stop = t.stop, qty = tOpenQty(t);
  if (price == null) return ['watch', 'Waiting for the first price check'];
  if (price <= stop || st?.active?.some((k) => k === `stop:${stop}`)) return ['avoid', `Stop-loss hit: exit ${qty} shares`];
  if (st?.inTrendEnds) return ['avoid', `Trend ended: exit, or tighten the stop to ${st.low10 ? rupees(st.low10, 2) : 'the 10-day low'}`];
  if (st?.active?.some((k) => k.startsWith('dist:'))) return ['wait', 'Heavy selling below the 50-day average: review'];
  if (R > 0 && price >= e0 + 3 * R) return ['strong', `3R reached: book profit or trail the stop under ${rupees(st?.low10 ?? e0 + 2 * R, 2)}`];
  if (R > 0 && price >= e0 + 2 * R) return ['strong', `2R reached: book half, trail the stop to ${rupees(Math.max(stop, e0 + R), 2)}`];
  if (t.target && price >= t.target) return ['strong', 'Your target reached: book profit'];
  if (t.plan?.addQty > 0 && !t.plan.done && price >= t.plan.addAbove) return ['buy', `Add ${t.plan.addQty} shares, then move the stop to ${rupees(e0, 2)}`];
  if (R > 0 && price >= e0 + R && stop < e0) return ['buy', `Up 1R: move the stop to ${rupees(e0, 2)} (break-even)`];
  if (price <= stop + Math.max(0.3 * R, stop * 0.01)) return ['wait', `Close to the stop ${rupees(stop, 2)}: be ready`];
  return ['watch', `Hold · stop ${rupees(stop, 2)}${t.plan?.addQty > 0 && !t.plan.done ? ` · add above ${rupees(t.plan.addAbove, 2)}` : ''}`];
}

function renderTrades() {
  if (!state.trades) {
    $('#meta').textContent = '';
    $('#view').innerHTML = '<div class="empty">Loading your trades…</div>';
    loadTrades().then(() => state.tab === 'trades' && render());
    return;
  }
  const st = state.tradeStatus;
  $('#meta').innerHTML = `Your trade journal. Exit alerts are checked every 30 minutes while the market is open, and after the close.` +
    (st?.checkedAt ? ` Last check: ${when(st.checkedAt)}.` : ' No check has run yet.') +
    (st?.errors?.length ? ` · <span class="down">${esc(st.errors.join('; '))}</span>` : '') +
    (state.tradesError ? ` · <span class="down">${esc(state.tradesError)}</span>` : '');
  const all = myTrades();
  const closed = all.filter((t) => tOpenQty(t) <= 0);
  $('#view').innerHTML = `<div class="trade-tools">
      ${canSaveTrades() ? '<button type="button" class="btn primary" data-ta="new">+ Add trade</button>' : '<span class="muted small">Adding trades needs the local server, or a sync token on the website.</span>'}
      ${state.backend ? '<button type="button" class="btn" data-ta="check">⟳ Check now</button>' : ''}
      <label class="check"><input type="checkbox" id="tr-closed"${state.showClosed ? ' checked' : ''} /> Show closed trades (${closed.length})</label>
      ${state.role === 'admin' && (state.trades.trades || []).some((t) => t.user && t.user !== state.user) ? `<label class="check"><input type="checkbox" id="tr-all"${state.tradesAll ? ' checked' : ''} /> Everyone's trades</label>` : ''}
    </div>
    <div id="tr-form"></div>
    <div id="tr-body"></div>`;
  renderTradeForm();
  renderTradeBody();
  refreshTradeLive();
}

function renderTradeBody() {
  const el = $('#tr-body');
  if (!el) return;
  const q = state.q.toLowerCase();
  const all = myTrades().filter((t) => !q || t.ticker.toLowerCase().includes(q) || (t.name || '').toLowerCase().includes(q));
  const open = all.filter((t) => tOpenQty(t) > 0).sort((a, b) => b.buys[0].date.localeCompare(a.buys[0].date));
  const closed = all.filter((t) => tOpenQty(t) <= 0).sort((a, b) => (b.exits.at(-1)?.date || '').localeCompare(a.exits.at(-1)?.date || ''));
  const showUser = state.tradesAll;

  // Totals
  let invested = 0, value = 0, riskNow = 0, priced = 0;
  for (const t of open) {
    const qty = tOpenQty(t), e = tAvgEntry(t), { price } = tradePrice(t);
    invested += qty * e;
    if (price != null) { priced++; value += qty * price; riskNow += Math.max(0, qty * (price - t.stop)); }
  }
  const openPnl = value - tsum(open.filter((t) => tradePrice(t).price != null), (t) => tOpenQty(t) * tAvgEntry(t));
  const realised = tsum(all, tRealised);
  const wins = closed.filter((t) => tRealised(t) > 0).length;
  const avgR = closed.length ? tsum(closed, (t) => (tAvgExit(t) - tAvgEntry(t)) / (tR(t) || 1)) / closed.length : null;
  const kpis = `<div class="kpis trade-kpis card">
      <div><span>Open positions</span><b>${open.length}</b><small>${rupees(invested)} invested</small></div>
      <div><span>Open P&amp;L</span><b class="${openPnl >= 0 ? 'up' : 'down'}">${priced ? rupees(openPnl) : '–'}</b><small>${priced && invested ? `${fmt((openPnl / invested) * 100, 2)}%` : ''}</small></div>
      <div><span>If every stop is hit</span><b class="down">${priced ? rupees(-riskNow) : '–'}</b><small>drop from today's prices</small></div>
      <div><span>Booked P&amp;L</span><b class="${realised >= 0 ? 'up' : 'down'}">${rupees(realised)}</b><small>${closed.length ? `${wins}/${closed.length} winners · avg ${fmt(avgR, 2)}R` : 'no closed trades yet'}</small></div>
    </div>`;

  const openRows = open.map((t) => {
    const qty = tOpenQty(t), e = tAvgEntry(t), R = tR(t), st = tradeStatus(t);
    const { price, chg, src } = tradePrice(t);
    const pnl = price != null ? qty * (price - e) : null;
    const rNow = price != null && R > 0 ? (price - t.buys[0].price) / R : null;
    const [k, text] = nextStep(t, price, st);
    return `<tr>
      <td>${chart(t.ticker)}${showUser && t.user ? ` <span class="muted small">${esc(t.user)}</span>` : ''}<div class="name small">${esc(t.name || '')}</div></td>
      <td>${esc(t.buys[0].date)}<div class="muted small">${daysFrom(t.buys[0].date)} days</div></td>
      <td class="num">${qty.toLocaleString('en-IN')}${t.plan?.addQty > 0 && !t.plan.done ? `<div class="muted small">+${t.plan.addQty} planned</div>` : ''}</td>
      <td class="num">${rupees(e, 2)}</td>
      <td class="num">${rupees(t.stop, 2)}<div class="muted small">${fmt(((e - t.stop) / e) * 100, 1)}% ${t.stop >= e ? 'above' : 'below'}</div></td>
      <td class="num">${price != null ? `${rupees(price, 2)}<div class="small">${chg != null ? pct(chg) : ''} <span class="muted">${src === 'live' ? 'live' : 'last check'}</span></div>` : '–'}</td>
      <td class="num">${pnl != null ? `<b class="${pnl >= 0 ? 'up' : 'down'}">${rupees(pnl)}</b><div class="small">${pct(((price - e) / e) * 100)}</div>` : '–'}</td>
      <td class="num">${rNow != null ? `<b class="${rNow >= 0 ? 'up' : 'down'}">${fmt(rNow, 2)}R</b>` : '–'}</td>
      <td class="next"><span class="dec d-${k}">${esc(text)}</span></td>
      <td class="actions">${canSaveTrades() ? `<button type="button" class="btn small" data-ta="exit" data-id="${t.id}">Exit</button><button type="button" class="btn small" data-ta="stop" data-id="${t.id}">Move stop</button><button type="button" class="btn small" data-ta="add" data-id="${t.id}">Add</button><button type="button" class="linkbtn" data-ta="edit" data-id="${t.id}">Edit</button><button type="button" class="linkbtn danger" data-ta="delete" data-id="${t.id}">Delete</button>` : ''}</td>
    </tr>`;
  }).join('');
  const openTable = open.length
    ? `<div class="table-wrap"><table class="trades"><thead><tr><th>Stock</th><th>Bought</th><th class="num">Qty</th><th class="num">Avg entry</th><th class="num">Stop-loss</th><th class="num">Now</th><th class="num">P&amp;L</th><th class="num">R</th><th>Next step</th><th></th></tr></thead><tbody>${openRows}</tbody></table></div>`
    : `<div class="empty">No open trades.${canSaveTrades() ? ' Use <b>+ Add trade</b>, or <b>Save as trade</b> in the Position Size tab.' : ''}</div>`;

  // Alerts the checker sent
  const sent = all.flatMap((t) => (tradeStatus(t)?.history || []).map((h) => ({ ...h, t }))).sort((a, b) => b.at.localeCompare(a.at)).slice(0, 12);
  const alerts = sent.length ? `<h3 class="sec-title">Recent exit alerts</h3><ul class="card warnings trade-alerts">${sent.map((h) => `<li class="w-${h.kind}"><span class="muted small">${when(h.at)}</span> ${esc(h.text)}</li>`).join('')}</ul>` : '';

  const closedTable = state.showClosed && closed.length ? `<h3 class="sec-title">Closed trades</h3><div class="table-wrap"><table class="trades"><thead><tr><th>Stock</th><th>Bought → sold</th><th class="num">Qty</th><th class="num">Entry</th><th class="num">Exit</th><th class="num">P&amp;L</th><th class="num">R</th><th>Reason</th><th></th></tr></thead><tbody>${closed.map((t) => {
    const p = tRealised(t), e = tAvgEntry(t), x = tAvgExit(t), r = tR(t) > 0 ? (x - e) / tR(t) : null;
    return `<tr><td>${chart(t.ticker)}${showUser && t.user ? ` <span class="muted small">${esc(t.user)}</span>` : ''}<div class="name small">${esc(t.name || '')}</div></td>
      <td>${esc(t.buys[0].date)} → ${esc(t.exits.at(-1).date)}<div class="muted small">${daysFrom(t.buys[0].date, t.exits.at(-1).date)} days</div></td>
      <td class="num">${tsum(t.exits, (y) => y.qty).toLocaleString('en-IN')}</td><td class="num">${rupees(e, 2)}</td><td class="num">${rupees(x, 2)}</td>
      <td class="num"><b class="${p >= 0 ? 'up' : 'down'}">${rupees(p)}</b><div class="small">${pct(((x - e) / e) * 100)}</div></td>
      <td class="num">${r != null ? `<b class="${r >= 0 ? 'up' : 'down'}">${fmt(r, 2)}R</b>` : '–'}</td>
      <td>${esc([...new Set(t.exits.map((y) => y.reason))].join(', '))}${t.notes ? `<div class="muted small">${esc(t.notes)}</div>` : ''}</td>
      <td class="actions">${canSaveTrades() ? `<button type="button" class="linkbtn danger" data-ta="delete" data-id="${t.id}">Delete</button>` : ''}</td></tr>`;
  }).join('')}</tbody></table></div>` : '';

  el.innerHTML = kpis + openTable + alerts + closedTable +
    '<p class="muted small disclaimer">P&amp;L is before brokerage and taxes. Alerts follow your plan and simple rules; they are not investment advice. Scheduled checks on GitHub can run a few minutes late.</p>';
}

// Live prices for open trades (only when the dashboard runs on your PC)
let tradeLiveAt = 0;
async function refreshTradeLive() {
  if (!state.market || Date.now() - tradeLiveAt < 60000) return;
  tradeLiveAt = Date.now();
  const tickers = [...new Set(myTrades().filter((t) => tOpenQty(t) > 0).map((t) => t.ticker))];
  await Promise.all(tickers.map(async (tk) => {
    const t = myTrades().find((x) => x.ticker === tk);
    if (t.symbol && !state.hits.has(tk)) state.hits.set(tk, { ticker: tk, symbol: t.symbol, name: t.name });
    try { state.live.set(tk, { ...(await fetchLive(tk)), fetched: Date.now() }); } catch { /* keep the last check */ }
  }));
  if (state.tab === 'trades') renderTradeBody();
}

// ----- forms: add / edit / move stop / add shares / exit -----
function renderTradeForm() {
  const el = $('#tr-form');
  const f = state.tradeForm;
  if (!el) return;
  if (!f) { el.innerHTML = ''; return; }
  const t = f.id ? myTrades().find((x) => x.id === f.id) : null;
  const v = f.values || {};
  const num = (id, label, value, attrs = '') => `<label class="field-col">${label}<input id="${id}" type="number" inputmode="decimal" value="${esc(value ?? '')}" ${attrs} /></label>`;
  const date = (id, value) => `<label class="field-col">Date<input id="${id}" type="date" value="${esc(value || istToday())}" max="${istToday()}" /></label>`;
  const price = t ? tradePrice(t).price : null;
  const buttons = (label) => `<div class="form-actions">${f.error ? `<span class="down">${esc(f.error)}</span>` : ''}<button type="button" class="btn" data-ta="cancel">Cancel</button><button type="button" class="btn primary" data-ta="save"${f.busy ? ' disabled' : ''}>${f.busy ? 'Saving…' : label}</button></div>`;
  let body = '';
  if (f.kind === 'new' || f.kind === 'edit') {
    const b = t?.buys[0];
    const val = (k, fallback) => v[k] ?? fallback;
    body = `<h3>${f.kind === 'new' ? 'Add a trade' : `Edit ${esc(t.ticker)}`}</h3>
      <div class="grid3">
        <label class="field-col">Ticker<input id="tf-ticker" list="tf-stocks" value="${esc(val('ticker', t?.ticker || ''))}" autocapitalize="characters" placeholder="e.g. BEL"${f.kind === 'edit' ? ' readonly' : ''} /></label>
        <datalist id="tf-stocks">${sizerOptions(sizerUniverse())}</datalist>
        ${date('tf-date', val('date', b?.date))}
        ${num('tf-qty', 'Shares bought', val('qty', b?.qty), 'min="1" step="1"')}
        ${num('tf-price', 'Buy price (₹)', val('price', b?.price), 'min="0" step="0.05"')}
        ${num('tf-stop', 'Stop-loss (₹)', val('stop', t?.initialStop), 'min="0" step="0.05"')}
        ${num('tf-target', 'Target (₹, optional)', val('target', t?.target), 'min="0" step="0.05"')}
        ${num('tf-addqty', 'Second part: shares (optional)', val('addQty', t?.plan?.addQty), 'min="0" step="1"')}
        ${num('tf-addabove', 'Buy the second part above (₹)', val('addAbove', t?.plan?.addAbove), 'min="0" step="0.05"')}
        <label class="field-col">Notes<input id="tf-notes" value="${esc(val('notes', t?.notes || ''))}" placeholder="Why you bought (optional)" /></label>
      </div>
      <p class="muted small">1R (your risk per share) = buy price − stop-loss. Alerts: stop hit or close, 1R up (move stop to break-even), second part, 2R / 3R / your target, Trend Ends, heavy selling.</p>`;
  } else if (f.kind === 'stop') {
    const e0 = t.buys[0].price, R = tR(t), st = tradeStatus(t);
    const ideas = [[e0, 'Break-even (entry)'], [e0 + R, 'Entry + 1R'], [st?.low10, '10-day low'], [st?.low20, '20-day low']]
      .filter(([x]) => x && (!price || x < price)).map(([x, l]) => `<button type="button" class="chip" data-stopidea="${x.toFixed(2)}">${l} ${rupees(x, 2)}</button>`).join('');
    body = `<h3>Move the stop-loss for ${esc(t.ticker)}</h3>
      <p class="muted small">Current stop ${rupees(t.stop, 2)}${price ? ` · price ${rupees(price, 2)}` : ''}. Only move a stop up, never down.</p>
      <div class="grid3">${num('tf-newstop', 'New stop-loss (₹)', v.newStop ?? t.stop, 'min="0" step="0.05"')}</div>
      ${ideas ? `<div class="stop-ideas"><span class="muted small">Ideas:</span>${ideas}</div>` : ''}`;
  } else if (f.kind === 'add') {
    body = `<h3>Add shares to ${esc(t.ticker)}</h3>
      <div class="grid3">${date('tf-date', v.date)}${num('tf-qty', 'Shares added', v.qty ?? (t.plan?.done ? '' : t.plan?.addQty), 'min="1" step="1"')}${num('tf-price', 'Price (₹)', v.price ?? (price ? price.toFixed(2) : ''), 'min="0" step="0.05"')}</div>
      <label class="check"><input type="checkbox" id="tf-be"${(v.be ?? true) ? ' checked' : ''} /> Move the stop for all shares to break-even (${rupees(t.buys[0].price, 2)})</label>`;
  } else if (f.kind === 'exit') {
    const st = tradeStatus(t);
    const reason = v.reason || (price != null && price <= t.stop ? 'Stop-loss hit' : st?.inTrendEnds ? 'Trend ended' : price != null && tR(t) > 0 && price >= t.buys[0].price + 2 * tR(t) ? 'Target reached' : 'Manual exit');
    body = `<h3>Sell ${esc(t.ticker)}</h3>
      <div class="grid3">${date('tf-date', v.date)}${num('tf-qty', `Shares sold (of ${tOpenQty(t)})`, v.qty ?? tOpenQty(t), `min="1" max="${tOpenQty(t)}" step="1"`)}${num('tf-price', 'Sell price (₹)', v.price ?? (price ? price.toFixed(2) : ''), 'min="0" step="0.05"')}
        <label class="field-col">Reason<select id="tf-reason">${['Stop-loss hit', 'Target reached', 'Trailing stop', 'Trend ended', 'Partial profit', 'Manual exit'].map((r) => `<option${r === reason ? ' selected' : ''}>${r}</option>`).join('')}</select></label></div>`;
  }
  el.innerHTML = `<form class="card trade-form" autocomplete="off" onsubmit="return false">${body}${buttons(f.kind === 'exit' ? 'Save sale' : 'Save')}</form>`;
}

function readTradeForm() {
  const v = (id) => $(`#${id}`)?.value ?? '';
  const n = (id) => (v(id) === '' ? null : Number(v(id)));
  return {
    ticker: v('tf-ticker').trim().toUpperCase(), date: v('tf-date'), qty: n('tf-qty'), price: n('tf-price'), stop: n('tf-stop'), target: n('tf-target'),
    addQty: n('tf-addqty'), addAbove: n('tf-addabove'), notes: v('tf-notes').trim(), newStop: n('tf-newstop'), be: !!$('#tf-be')?.checked, reason: v('tf-reason'),
  };
}

async function submitTradeForm() {
  const f = state.tradeForm;
  const v = readTradeForm();
  f.values = v;
  const fail = (msg) => { f.error = msg; renderTradeForm(); };
  const okQty = (q) => Number.isInteger(q) && q > 0;
  let mutate, note;
  if (f.kind === 'new' || f.kind === 'edit') {
    if (!v.ticker) return fail('Enter a ticker.');
    if (!okQty(v.qty)) return fail('Shares must be a whole number above 0.');
    if (!(v.price > 0)) return fail('Enter the buy price.');
    if (!(v.stop > 0) || v.stop >= v.price) return fail('The stop-loss must be below the buy price.');
    if (v.target && v.target <= v.price) return fail('The target must be above the buy price.');
    if (v.addQty && !(v.addAbove > v.price)) return fail('Set the price above which you will buy the second part (above the buy price).');
    const plan = v.addQty > 0 ? { addQty: v.addQty, addAbove: v.addAbove, done: false } : null;
    const live = state.live.get(v.ticker), hit = state.hits.get(v.ticker), known = sizerUniverse().get(v.ticker);
    const name = live?.name || hit?.name || known?.name || '';
    if (f.kind === 'new') {
      const t = { id: newId(), user: state.user, ticker: v.ticker, symbol: toSymbol(v.ticker), name, buys: [{ date: v.date || istToday(), qty: v.qty, price: v.price }], exits: [],
        initialStop: v.stop, stop: v.stop, stopHistory: [], target: v.target || null, plan, notes: v.notes, createdAt: new Date().toISOString() };
      mutate = (book) => book.trades.push(t);
      note = `add ${v.ticker}`;
    } else {
      mutate = withTrade(f.id, (t) => {
        const movedStop = t.stop !== t.initialStop;
        t.buys[0] = { ...t.buys[0], date: v.date, qty: v.qty, price: v.price };
        t.initialStop = v.stop;
        if (!movedStop) t.stop = v.stop;
        t.target = v.target || null;
        t.plan = plan ? { ...plan, done: t.plan?.done || false } : null;
        t.notes = v.notes;
        t.updatedAt = new Date().toISOString();
      });
      note = `edit ${v.ticker}`;
    }
  } else if (f.kind === 'stop') {
    const t = myTrades().find((x) => x.id === f.id);
    if (!(v.newStop > 0)) return fail('Enter the new stop-loss.');
    const p = tradePrice(t).price;
    if (p && v.newStop >= p) return fail(`The stop must be below the current price ${rupees(p, 2)}. If the price is already there, sell instead.`);
    mutate = withTrade(f.id, (x) => { x.stopHistory = [...(x.stopHistory || []), { date: istToday(), from: x.stop, stop: v.newStop }]; x.stop = v.newStop; x.updatedAt = new Date().toISOString(); });
    note = `stop ${t.ticker} ${v.newStop}`;
  } else if (f.kind === 'add') {
    if (!okQty(v.qty)) return fail('Shares must be a whole number above 0.');
    if (!(v.price > 0)) return fail('Enter the price.');
    mutate = withTrade(f.id, (x) => {
      x.buys.push({ date: v.date || istToday(), qty: v.qty, price: v.price });
      if (x.plan) x.plan.done = true;
      if (v.be && x.stop < x.buys[0].price) { x.stopHistory = [...(x.stopHistory || []), { date: istToday(), from: x.stop, stop: x.buys[0].price }]; x.stop = x.buys[0].price; }
      x.updatedAt = new Date().toISOString();
    });
    note = 'add shares';
  } else if (f.kind === 'exit') {
    const t = myTrades().find((x) => x.id === f.id);
    if (!okQty(v.qty) || v.qty > tOpenQty(t)) return fail(`Shares sold must be between 1 and ${tOpenQty(t)}.`);
    if (!(v.price > 0)) return fail('Enter the sell price.');
    mutate = withTrade(f.id, (x) => { x.exits.push({ date: v.date || istToday(), qty: v.qty, price: v.price, reason: v.reason }); x.updatedAt = new Date().toISOString(); });
    note = `sell ${t.ticker}`;
  }
  f.busy = true; f.error = '';
  renderTradeForm();
  try {
    await saveTrades(mutate, note);
    state.tradeForm = null;
    render();
  } catch (e) {
    f.busy = false;
    fail(e.message);
  }
}

async function tradeAction(btn) {
  const a = btn.dataset.ta, id = btn.dataset.id;
  if (a === 'new') { state.tradeForm = { kind: 'new' }; renderTradeForm(); $('#tf-ticker')?.focus(); return; }
  if (a === 'cancel') { state.tradeForm = null; renderTradeForm(); return; }
  if (a === 'save') return submitTradeForm();
  if (a === 'check') return runSync('trades');
  if (a === 'delete') {
    const t = myTrades().find((x) => x.id === id);
    if (!t || !confirm(`Delete the ${t.ticker} trade from the journal? This can't be undone.`)) return;
    try { await saveTrades((book) => { book.trades = book.trades.filter((x) => x.id !== id); }, `delete ${t.ticker}`); render(); } catch (e) { alert(e.message); }
    return;
  }
  if (['edit', 'stop', 'add', 'exit'].includes(a)) { state.tradeForm = { kind: a, id }; renderTradeForm(); $('#tr-form').scrollIntoView?.({ behavior: 'smooth', block: 'nearest' }); }
}

// ---------- login log (admin) ----------
async function renderLogins() {
  $('#meta').innerHTML = `Who signed in to the dashboard, newest first. <button type="button" class="btn small" id="logins-refresh">Refresh</button>`;
  if (!state.backend) {
    $('#view').innerHTML = '<div class="empty">The login log needs the online setup (SYNC_TOKEN secret) or the local server.</div>';
    return;
  }
  if (!state.logins) {
    $('#view').innerHTML = '<div class="empty">Loading…</div>';
    try { state.logins = await state.backend.logins(); } catch (e) { $('#view').innerHTML = `<div class="empty">Could not load the login log: ${esc(e.message)}</div>`; return; }
    if (state.tab !== 'logins') return;
  }
  const q = state.q.toLowerCase();
  const rows = state.logins.filter((l) => !q || `${l.user} ${l.device} ${l.event}`.toLowerCase().includes(q));
  $('#view').innerHTML = rows.length
    ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>User</th><th>Event</th><th>Device</th></tr></thead><tbody>${rows
      .map((l) => `<tr><td>${esc(when(l.at))}</td><td><b>${esc(l.user)}</b></td><td>${esc(l.event)}</td><td class="muted">${esc(l.device)}</td></tr>`).join('')}</tbody></table></div>`
    : '<div class="empty">No sign-ins recorded yet.</div>';
}

// ---------- search history: every date a stock came up in the trend lists or stocks to watch ----------
const histCache = new Map();
const histLoad = (file, fix = (x) => x) => {
  if (!histCache.has(file)) histCache.set(file, load(file).then(fix).catch(() => null));
  return histCache.get(file);
};
const shortDate = (d) => new Date(`${d}T00:00:00Z`).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: '2-digit', timeZone: 'UTC' });
// Tickers match from the start ("tata" → TATAMOTORS); company names match any word ("forge" → Bharat Forge)
function stockMatches(q, ticker, name) {
  if (ticker && ticker.toLowerCase().startsWith(q)) return true;
  const n = String(name || '').toLowerCase();
  return q.includes(' ') ? n.includes(q) : n.split(/[^a-z0-9&]+/).some((w) => w.startsWith(q));
}
let histTimer = null, histSeq = 0;
function scheduleHistory() {
  clearTimeout(histTimer);
  const q = state.q.toLowerCase();
  const el = $('#history');
  if (q.length < 2 || state.tab === 'logins') { histSeq++; el.hidden = true; el.innerHTML = ''; return; }
  histTimer = setTimeout(() => renderHistory(q), 250);
}
async function renderHistory(q) {
  const seq = ++histSeq;
  const el = $('#history');
  el.hidden = false;
  el.innerHTML = '<span class="muted">Searching all dates…</span>';
  const snapDates = state.snapDates.slice(0, 120), newsDates = [...state.newsDates].sort().reverse().slice(0, 120);
  const [snaps, newsList] = await Promise.all([
    Promise.all(snapDates.map((d) => histLoad(`${d}.json`))),
    Promise.all(newsDates.map((d) => histLoad(`news-${d}.json`, normalizeNews))),
  ]);
  if (seq !== histSeq) return;
  const stocks = new Map();
  const stockFor = (ticker, name) => {
    const key = ticker || `name:${normName(name)}`;
    if (!stocks.has(key)) stocks.set(key, { ticker, name, kinds: { trendStarts: [], topBullish: [], trendEnds: [], news: [] }, watchlist: false, last: '' });
    const s = stocks.get(key);
    if (!s.name && name) s.name = name;
    return s;
  };
  snaps.forEach((snap, i) => {
    if (!snap) return;
    const d = snapDates[i];
    for (const tab of ['trendStarts', 'topBullish', 'trendEnds'])
      for (const r of snap[tab] || [])
        if (stockMatches(q, r.ticker, r.name)) {
          const s = stockFor(r.ticker, r.name);
          s.kinds[tab].push({ d, tab, note: r.score != null ? `Signal ${fmt(r.score)}` : '' });
          if (d > s.last) s.last = d;
        }
    for (const r of snap.watchlist?.items || []) if (stockMatches(q, r.ticker, r.name)) stockFor(r.ticker, r.name).watchlist = true;
  });
  newsList.forEach((n, i) => {
    if (!n) return;
    const d = newsDates[i];
    const found = new Map();
    for (const src of okSources(n))
      for (const sec of src.sections)
        for (const it of sec.items)
          if (stockMatches(q, it.ticker, it.company)) {
            const s = stockFor(it.ticker, it.company);
            if (!found.has(s)) found.set(s, new Set());
            found.get(s).add(src.label);
          }
    for (const [s, labels] of found) {
      s.kinds.news.push({ d, tab: 'news', note: [...labels].join(', ') });
      if (d > s.last) s.last = d;
    }
  });
  const list = [...stocks.values()].filter((s) => s.last || s.watchlist).sort((a, b) => b.last.localeCompare(a.last));
  const KINDS = [['trendStarts', 'Trend start'], ['topBullish', 'Top bullish'], ['trendEnds', 'Trend end'], ['news', 'Stocks to watch']];
  const chip = (e) => `<button type="button" class="hist-date${e.d === state.date ? ' current' : ''}" data-hist-date="${e.d}" data-hist-tab="${e.tab}" title="Open ${e.d}">${shortDate(e.d)}${e.note ? ` <small>${esc(e.note)}</small>` : ''}</button>`;
  const shown = list.slice(0, 15);
  el.innerHTML = `<div class="history-head"><b>History for "${esc(state.q)}"</b><span class="muted small">${
    list.length ? `${list.length} stock${list.length === 1 ? '' : 's'} found${list.length > shown.length ? `, showing ${shown.length}; type more to narrow it` : ''} · click a date to open it` : 'searched every saved date'}</span></div>` +
    (list.length ? shown.map((s) => `<div class="hist-stock"><div class="hist-name">${esc(s.name || s.ticker)}${s.ticker ? ` · ${chart(s.ticker)}` : ''}${s.watchlist ? TAG_BADGES.watchlist : ''}</div>` +
      KINDS.filter(([k]) => s.kinds[k].length).map(([k, label]) => `<div class="hist-row"><span class="hist-kind">${label} <span class="count">${s.kinds[k].length}</span></span>${
        s.kinds[k].sort((a, b) => b.d.localeCompare(a.d)).map(chip).join('')}</div>`).join('') +
      (s.last ? '' : '<div class="hist-row muted">On your watchlist, but not in any trend list or stocks to watch yet.</div>') + '</div>').join('')
      : '<div class="muted">This stock has not come up in Trend Starts, Top Bullish, Trend Ends or Stocks to Watch on any saved date.</div>');
}

// ---------- main render ----------
function render() {
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === state.tab));
  const s = state.snap;
  $('#c-trendStarts').textContent = s?.trendStarts.length ?? '';
  $('#c-trendEnds').textContent = s?.trendEnds.length ?? '';
  $('#c-topBullish').textContent = s?.topBullish?.length || '';
  $('#c-watchlist').textContent = s?.watchlist?.items?.length ?? '';
  $('#c-alerts').textContent = s?.alerts?.length || '';
  $('#c-trades').textContent = state.trades ? myTrades().filter((t) => tOpenQty(t) > 0).length || '' : '';
  const cg = state.news ? commonGroups(state.news) : null;
  $('#c-news').textContent = cg ? cg.groups.length : '';
  $('#c-common').textContent = cg && cg.srcs.length > 1 ? cg.groups.filter((g) => g.sourceCount === cg.srcs.length).length : '';

  if (state.tab === 'logins') return renderLogins();
  if (state.tab === 'news') return renderNews();
  if (state.tab === 'common') return renderCommon();
  if (state.tab === 'sizer') return renderSizer();
  if (state.tab === 'trades') return renderTrades();
  if (!s) {
    $('#meta').textContent = '';
    $('#view').innerHTML = '<div class="empty">No trend data for this date yet. Use <b>Sync trends</b> to fetch it.</div>';
    return;
  }
  const wlNote = s.watchlist?.error ? ` · <span class="down">Watchlist: ${esc(s.watchlist.error)}</span>` : '';
  const olderNote = s.date !== state.date ? ` · <b>no snapshot on ${esc(state.date)} yet, showing ${esc(s.date)}</b>` : '';
  $('#meta').innerHTML = `Snapshot ${esc(s.date)} · updated ${when(s.fetchedAt)}` +
    (state.tab === 'trendStarts' && s.trendStarts.some((r) => r.mkt) ? ' · Volume is for the latest session; click a Decision to see the reasons' : '') +
    (state.tab === 'trendStarts' && s.volumeError ? ` · <span class="down">Volume: ${esc(s.volumeError)}</span>` : '') +
    (state.tab === 'topBullish' ? ' · Stocks still in an up-trend after their trend start; Days = days since the trend started' : '') +
    (state.tab === 'topBullish' && s.topBullishError ? ` · <span class="down">Top Bullish: ${esc(s.topBullishError)}</span>` : '') +
    (state.prev ? ` · NEW = not in the ${esc(state.prev.date)} list` : '') + olderNote + wlNote;

  if (state.tab === 'alerts') {
    const a = s.alerts || [];
    $('#view').innerHTML = a.length
      ? `<ul class="alerts">${a.map((x) => `<li>${esc(x.text)}</li>`).join('')}</ul>`
      : '<div class="empty">No alerts on this date.</div>';
    return;
  }
  const hasVol = state.tab === 'trendStarts' && s.trendStarts.some((r) => r.mkt);
  const cols = COLUMNS[state.tab === 'watchlist' ? 'watchlist' : 'trend'].filter((c) => hasVol || !c[3]?.includes('vol-col'));
  const rows = rowsFor(state.tab);
  const prevList = state.tab === 'watchlist' ? state.prev?.watchlist?.items : state.prev?.[state.tab];
  const prevSet = new Set((prevList || []).map((r) => r.ticker));
  const sort = state.sort[state.tab];
  if (!rows.length) {
    $('#view').innerHTML = `<div class="empty">${state.tab === 'watchlist' ? 'Watchlist is empty. Add tickers in config.json.'
      : state.tab === 'topBullish' && !s.topBullish ? 'Top Bullish was not saved for this date (it was added on 2 Jan 2027). Pick a newer date or use <b>Sync trends</b>.'
      : state.q ? 'No matches.' : 'No stocks.'}</div>`;
    return;
  }
  $('#view').innerHTML = `<div class="table-wrap"><table><thead><tr><th class="num">#</th>${cols
    .map(([k, label, , cls]) => `<th data-key="${k}" class="${cls || ''}">${label}${sort?.key === k ? (sort.dir > 0 ? ' ▲' : ' ▼') : ''}</th>`)
    .join('')}</tr></thead><tbody>${rows
    .map((r, i) => `<tr><td class="num muted">${i + 1}</td>${cols
      .map(([, , f, cls]) => `<td class="${cls || ''}">${f(r, !!prevList && !prevSet.has(r.ticker))}</td>`).join('')}</tr>` +
      (hasVol && r.mkt ? `<tr class="why-row" hidden><td></td><td colspan="${cols.length}">${whyList(decisionFor(r), r.mkt)}</td></tr>` : ''))
    .join('')}</tbody></table></div>`;
}

async function selectDate(date) {
  state.date = date;
  // Trend tabs show that date's snapshot, or the latest one before it (the trend lists update around 6 PM)
  const snapDate = state.snapDates.find((d) => d <= date);
  state.snap = snapDate ? await load(`${snapDate}.json`) : null;
  const prevDate = snapDate ? state.snapDates.find((d) => d < snapDate) : null;
  state.prev = prevDate ? await load(`${prevDate}.json`).catch(() => null) : null;
  state.news = state.newsDates.includes(date) ? normalizeNews(await load(`news-${date}.json`).catch(() => null)) : null;
  render();
}

async function loadIndex() {
  const res = await fetch('data/index.json', { cache: 'no-store' });
  return res.ok ? res.json() : { dates: [] };
}

async function refreshData(keepDate) {
  const index = await loadIndex();
  state.index = index;
  state.snapDates = [...(index.dates || [])].sort().reverse();
  state.newsDates = index.newsDates || [];
  histCache.clear();
  // The market is closed on Saturday and Sunday, so those dates are left out of the list
  const all = [...new Set([...state.snapDates, ...state.newsDates])].sort().reverse();
  const weekdays = all.filter((d) => ![0, 6].includes(new Date(`${d}T00:00:00Z`).getUTCDay()));
  state.dates = weekdays.length ? weekdays : all;
  if (!state.dates.length) {
    $('#date').innerHTML = '';
    $('#view').innerHTML = '<div class="empty">No data yet. Use the <b>Sync all</b> button to fetch it.</div>';
    return;
  }
  const date = keepDate && state.dates.includes(keepDate) && keepDate !== state.dates[1] ? keepDate : state.dates[0];
  $('#date').innerHTML = state.dates.map((d) => `<option${d === date ? ' selected' : ''}>${d}</option>`).join('');
  await selectDate(date);
  scheduleHistory();
}

// ---------- sync buttons ----------
function setStatus(kind, html) {
  const el = $('#sync-status');
  el.hidden = !html;
  el.className = `sync-status ${kind || ''}`;
  el.innerHTML = (kind === 'busy' ? '<span class="spinner"></span>' : '') + `<span>${html || ''}</span>`;
}
async function runSync(job) {
  const buttons = document.querySelectorAll('#sync button');
  buttons.forEach((b) => { b.disabled = true; });
  const before = state.index?.updatedAt;
  const label = { trends: 'trends and watchlist', news: 'stocks to watch', trades: 'trade exit checks', all: 'all data' }[job];
  try {
    setStatus('busy', `Syncing ${label}…`);
    await state.backend.sync(job, (msg) => setStatus('busy', `Syncing ${label}: ${esc(msg)}`));
    if (state.backend.name === 'github' && job !== 'trades') {
      // The run publishes the new data to the website; wait until it is live
      setStatus('busy', `Syncing ${label}: publishing to the website…`);
      for (let i = 0; i < 24 && (await loadIndex().catch(() => ({}))).updatedAt === before; i++) await sleep(10000);
    }
    await loadTrades();
    await refreshData(state.date);
    setStatus('ok', `✓ ${label[0].toUpperCase() + label.slice(1)} synced at ${new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' })}.`);
    setTimeout(() => { if ($('#sync-status').classList.contains('ok')) setStatus('', ''); }, 8000);
  } catch (e) {
    setStatus('err', `Sync failed: ${esc(e.message)}`);
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
  }
}

// ---------- events ----------
$('#tabs').addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (b) { state.tab = b.dataset.tab; location.hash = state.tab; render(); scheduleHistory(); }
});
$('#view').addEventListener('click', (e) => {
  const sz = e.target.closest('[data-size]');
  if (sz) { state.sizerTicker = sz.dataset.size; state.tab = 'sizer'; location.hash = 'sizer'; render(); window.scrollTo?.(0, 0); return; }
  const ta = e.target.closest('[data-ta]');
  if (ta) { tradeAction(ta); return; }
  const si = e.target.closest('[data-stopidea]');
  if (si) { $('#tf-newstop').value = si.dataset.stopidea; return; }
  const sv = e.target.closest('[data-save-trade]');
  if (sv) { saveFromSizer(); return; }
  const wb = e.target.closest('[data-why]');
  if (wb) { const row = wb.closest('tr').nextElementSibling; if (row?.classList.contains('why-row')) row.hidden = !row.hidden; return; }
  const us = e.target.closest('[data-usestop]');
  if (us) {
    document.querySelector('input[name="sz-slmode"][value="price"]').checked = true;
    $('#sz-slprice').disabled = false; $('#sz-slpct').disabled = true;
    $('#sz-slprice').value = us.dataset.usestop;
    $('#sz-slprice').dispatchEvent(new Event('input', { bubbles: true }));
    return;
  }
  const rl = e.target.closest('[data-refresh-live]');
  if (rl) { state.live.delete(rl.dataset.refreshLive); loadLive(rl.dataset.refreshLive); return; }
  const pill = e.target.closest('[data-source]');
  if (pill) { state.newsSource = pill.dataset.source; render(); return; }
  const th = e.target.closest('th[data-key]');
  if (!th) return;
  const cur = state.sort[state.tab];
  state.sort[state.tab] = { key: th.dataset.key, dir: cur?.key === th.dataset.key ? -cur.dir : -1 };
  render();
});
$('#meta').addEventListener('click', (e) => {
  if (e.target.id === 'logins-refresh') { state.logins = null; render(); }
});
$('#view').addEventListener('input', onSizerInput);
$('#view').addEventListener('change', (e) => {
  onSizerInput(e);
  if (e.target.id === 'news-sort') { state.newsSort = e.target.value; render(); }
  if (e.target.id === 'tr-closed') { state.showClosed = e.target.checked; renderTradeBody(); }
  if (e.target.id === 'tr-all') { state.tradesAll = e.target.checked; render(); }
  if (e.target.id === 'common-min') { state.commonMin = Number(e.target.value); render(); }
});
$('#sync').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-sync]');
  if (b && state.backend) runSync(b.dataset.sync);
});
$('#search').addEventListener('input', (e) => { state.q = e.target.value.trim(); render(); scheduleHistory(); });
$('#history').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-hist-date]');
  if (!b) return;
  const d = b.dataset.histDate;
  if (![...$('#date').options].some((o) => o.value === d)) $('#date').insertAdjacentHTML('beforeend', `<option>${d}</option>`);
  $('#date').value = d;
  state.tab = b.dataset.histTab; location.hash = state.tab;
  await selectDate(d);
  scheduleHistory();
});
$('#date').addEventListener('change', (e) => selectDate(e.target.value));
$('#logout').addEventListener('click', () => {
  sessionStorage.removeItem(SESSION_KEY);
  localStorage.removeItem(SESSION_KEY);
  location.reload();
});

// ---------- start-up ----------
async function enterApp(session, event) {
  if (session) {
    await useDataKey(session.k);
    state.app = await load('app.json').catch(() => null); // also proves the key still works
    if (!state.app) throw new Error('session expired');
    state.user = session.user;
    state.role = session.role;
    $('#whoami').innerHTML = `Signed in as <b>${esc(state.user)}</b>${state.role === 'admin' ? '<span class="role">Admin</span>' : ''}`;
    $('#logout').hidden = false;
    $('#tab-logins').hidden = state.role !== 'admin';
  }
  if (state.tab === 'logins' && state.role !== 'admin') state.tab = 'trendStarts';
  $('#boot').hidden = true;
  $('#login').hidden = true;
  $('#app').hidden = false;
  state.backend = await detectBackend();
  $('#sync').hidden = !state.backend;
  state.market = state.backend?.name === 'local';
  loadTrades().then(() => { if (state.tab === 'trades') render(); else $('#c-trades').textContent = myTrades().filter((t) => tOpenQty(t) > 0).length || ''; });
  if (session && event && state.backend) state.backend.log({ user: state.user, event, device: deviceName() }).catch((e) => console.warn('login log:', e.message));
  await refreshData();
}

function showLogin(index) {
  $('#boot').hidden = true;
  $('#app').hidden = true;
  $('#login').hidden = false;
  $('#username').focus();
  $('#login').onsubmit = async (e) => {
    e.preventDefault();
    const btn = $('#login button[type=submit]');
    btn.disabled = true;
    $('#login-error').textContent = '';
    try {
      const s = await unlock(index, $('#username').value, $('#password').value);
      if (!s) { $('#login-error').textContent = 'Wrong username or password.'; return; }
      $('#password').value = '';
      ($('#remember').checked ? localStorage : sessionStorage).setItem(SESSION_KEY, JSON.stringify(s));
      sessionStorage.setItem('stockDashVisitLogged', '1');
      await enterApp(s, 'signed in');
    } catch (err) {
      $('#login-error').textContent = `Could not sign in: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  };
}

(async () => {
  const hash = location.hash.slice(1);
  if (TABS.includes(hash)) state.tab = hash;
  const index = await loadIndex().catch(() => ({ dates: [] }));
  if (!index.users) return enterApp(null); // no users configured: open dashboard
  const saved = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY);
  if (saved) {
    try {
      // A remembered sign-in is logged once per browser session as a "returning visit"
      const first = !sessionStorage.getItem('stockDashVisitLogged');
      sessionStorage.setItem('stockDashVisitLogged', '1');
      return await enterApp(JSON.parse(saved), first ? 'returning visit' : null);
    } catch {
      sessionStorage.removeItem(SESSION_KEY);
      localStorage.removeItem(SESSION_KEY);
    }
  }
  showLogin(index);
})();
