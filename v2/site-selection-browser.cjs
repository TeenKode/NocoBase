'use strict';

// Disposable local fixture only. Every interaction below uses the stock UI;
// the route gate either passes the original request untouched or aborts it.
const fs = require('node:fs');
const { X509Certificate, createHash } = require('node:crypto');
const ORIGIN = 'https://127.0.0.1:18443';
const UPDATE = '/api/schoolSites:update';
const SAFE_GET = new Set([
  'app:getInfo', 'app:getLang', 'auth:check', 'authenticators:publicList',
  'roles:check', 'collections:listMeta', 'dataSources:listEnabled', 'desktopRoutes:listAccessible',
  'flowModels:findOne', 'pm:listEnabled', 'pm:listEnabledV2', 'systemSettings:get', 'themeConfig:list',
  'roles:list', 'collectionCategories:list', 'collections:list', 'dataSources/main/collections:list',
  'asyncTasks:list', 'myInAppMessages:count', 'userWorkflowTasks:listMine',
  'uiSchemaTemplates:list', 'blockTemplates:list', 'environmentVariables', 'schoolSites:list',
]);
// These four named stock reads use POST for their query body.
const SAFE_QUERY_POST = new Set(['authenticators:publicList', 'userWorkflowTasks:listMine',
  'dataSources:listEnabled', 'collections:listMeta']);
const phases = new Set(['cancel', 'show', 'hide']);
const ensure = (condition, reason) => { if (!condition) throw new Error(reason); };
function isSavedRoute(href, schema) {
  // The pinned modern client, hidden tab disabled. A fallback page can render
  // the same collection; only the exact saved page is evidence in this test.
  return typeof schema === 'string' && /^[a-z0-9]{11}$/.test(schema) && href === ORIGIN + '/v/admin/' + schema;
}
function validateConfig(c) {
  ensure(c && phases.has(c.mode) && /^[a-z0-9]{11}$/.test(c.schema) &&
    typeof c.username === 'string' && c.username.length > 0 && typeof c.password === 'string' && c.password.length > 0,
    'bad fixture');
  ensure(Array.isArray(c.selected) && c.selected.length === 2 &&
    [c.decoy, ...c.selected].every(s => typeof s === 'string' && /^[1-9][0-9]{15,18}$/.test(s) && BigInt(s) > (1n << 53n)) &&
    new Set([c.decoy, ...c.selected]).size === 3 && Number(c.selected[0]) === Number(c.decoy), 'bad exact keys');
  ensure(c.title && c.button && c.confirm?.enable === true && c.confirm.title && c.confirm.content, 'bad stock labels');
}
function exactWire(c, request, auth, h = request.headers()) {
  const u = new URL(request.url());
  const candidate = u.searchParams.get('filter');
  const matches = [c.selected, [...c.selected].reverse()].some(ids =>
    candidate === JSON.stringify({$and: [{id: {$in: ids}}]}));
  return u.origin === ORIGIN && !u.username && !u.password && !u.hash && u.pathname === UPDATE &&
    request.method() === 'POST' && request.redirectedFrom() === null &&
    [...u.searchParams.keys()].join(',') === 'filter' && matches &&
    h['x-data-source'] === 'main' && h['authorization'] === 'Bearer ' + auth && Boolean(auth) &&
    (!h['x-role'] || h['x-role'] === 'root') && /^application\/json(?:;|$)/i.test(h['content-type'] || '') &&
    request.postData() === JSON.stringify({published: c.mode !== 'hide'});
}
// Categories are finite and contain no values from the observed URL. This is
// private-fixture diagnosis, not an allowlist or a way to infer credentials.
const PATH_MARKERS = new Map([
  ['/signin', 'legacy-signin'], ['/signin/', 'legacy-signin-slash'],
  ['/v/signin/', 'modern-signin-slash'], ['/v/index.html', 'modern-index'],
  ['/v/admin/', 'modern-admin-slash'], ['/index.html', 'legacy-index'],
  // In 2.2.53 localization and data-visualization name this AMD dependency.
  // With AI excluded from pm:listEnabledV2, RequireJS's "./" fallback resolves
  // to this path relative to the stock page, not to a published client asset.
  ['/v/admin/@nocobase/plugin-ai/client-v2.js', 'disabled-ai-amd-fallback'],
  ['/__umi/api/bundle-status', 'legacy-bundle-status'],
  ['/v/__umi/api/bundle-status', 'modern-bundle-status'],
  ['/manifest.json', 'legacy-manifest'], ['/v/manifest.json', 'modern-manifest'],
  ['/site.webmanifest', 'legacy-webmanifest'], ['/v/site.webmanifest', 'modern-webmanifest'],
  ['/robots.txt', 'legacy-robots'], ['/v/robots.txt', 'modern-robots'],
  ['/favicon.png', 'legacy-favicon-png'], ['/v/favicon.png', 'modern-favicon-png'],
  ['/apple-touch-icon.png', 'legacy-touch-icon'], ['/v/apple-touch-icon.png', 'modern-touch-icon'],
]);
const REQUEST_KINDS = new Set(['document', 'script', 'stylesheet', 'image', 'font', 'manifest', 'fetch', 'xhr']);
function deniedAppPath(path, req) {
  let marker = PATH_MARKERS.get(path);
  if (!marker) {
    if (/^\/dist\/2\.2\.53\/v\//.test(path)) marker = 'versioned-modern-static';
    else if (/^\/dist\/2\.2\.53\/static\/plugins\//.test(path)) marker = 'versioned-plugin-static';
    else if (path.startsWith('/dist/')) marker = 'other-versioned';
    else if (path.startsWith('/v/api/')) marker = 'modern-prefixed-api';
    else if (path.startsWith('/v/admin/')) marker = 'other-modern-admin';
    else if (path.startsWith('/admin/')) marker = 'other-legacy-admin';
    else if (path.startsWith('/v/')) marker = 'other-modern';
    else marker = 'unclassified';
  }
  const kind = req.resourceType();
  return 'unexpected application path: ' + marker + '/' + (REQUEST_KINDS.has(kind) ? kind : 'other') +
    (req.redirectedFrom() ? '/redirect' : '');
}
function gateFor(c) {
  const gate = { setup: true, login: false, logins: 0, auth: null, armed: false, attempts: 0, reserved: null, admitted: null, fault: null };
  gate.deny = reason => { if (!gate.fault) gate.fault = reason; return false; };
  gate.pass = req => {
    if (gate.fault) return false;
    const u = new URL(req.url());
    if (u.origin !== ORIGIN || u.username || u.password) return gate.deny('outside fixture');
    const p = u.pathname, method = req.method();
    if (p === UPDATE) {
      // Consume the one-shot gate before any await, even for an invalid body.
      const armed = gate.armed; gate.armed = false; gate.attempts++;
      if (!armed || !gate.auth || c.mode === 'cancel' || gate.attempts !== 1)
        return gate.deny('unexpected site update');
      gate.reserved = req;
      return true;
    }
    if (p === '/api/auth:signIn' && method === 'POST') {
      if (!gate.login || ++gate.logins !== 1 || u.search || req.redirectedFrom()) return gate.deny('unexpected login');
      gate.login = false;
      return true;
    }
    if (p === '/api/auth:syncCookies' && method === 'POST' && !u.search && !req.redirectedFrom() && gate.setup && !gate.armed)
      return true;
    if (method === 'POST' && p.startsWith('/api/') && SAFE_QUERY_POST.has(p.slice(5)) && !req.redirectedFrom())
      return true;
    if (method !== 'GET') return gate.deny('unexpected write');
    if (p.startsWith('/api/')) {
      if (!SAFE_GET.has(p.slice(5))) return gate.deny('unexpected API read');
    } else if (!(p === '/' || p === '/v' || p === '/v/' || p === '/v/admin' ||
      p === '/v/admin/' + c.schema || p === '/v/signin' ||
      /^\/(?:v\/)?(?:client|static|assets|public|node_modules|files|storage|favicon|file-placeholder)\//.test(p) ||
      /^\/(?:v\/)?(?:favicon(?:_no_exist)?\.ico|global\.css|browser-checker\.js|nocobase\.png)$/.test(p))) {
      return gate.deny(deniedAppPath(p, req));
    }
    return true;
  };
  gate.verifyWrite = (req, headers) => {
    if (gate.fault || gate.reserved !== req || gate.admitted || !exactWire(c, req, gate.auth, headers))
      return gate.deny('invalid site update wire');
    gate.admitted = req;
    return true;
  };
  return gate;
}
function responseRows(raw, c) {
  const ids = new Set();
  const body = JSON.parse(raw.toString('utf8'));
  ensure(body && Object.keys(body).length === 1 && Array.isArray(body.data) && body.data.length === 2, 'missing two-row acknowledgement');
  for (const row of body.data) {
    ensure(row && typeof row.id === 'string' && c.selected.includes(row.id) && !ids.has(row.id) &&
      row.published === (c.mode === 'show'), 'incorrect row acknowledgement');
    ids.add(row.id);
  }
}
async function run(c, { chromium, chrome, pin }) {
  validateConfig(c);
  const gate = gateFor(c);
  let stage = 'start stock browser', browser, context, page;
  try {
    browser = await chromium.launch({executablePath: chrome, headless: true, timeout: 30000,
      args: ['--disable-background-networking', '--no-proxy-server', '--disable-extensions',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--ignore-certificate-errors-spki-list=' + pin]});
    context = await browser.newContext({locale: 'ru-RU', timezoneId: 'UTC', serviceWorkers: 'block',
      acceptDownloads: false, viewport: {width: 1280, height: 900}});
    await context.route('**/*', async route => {
      const req = route.request();
      if (!gate.pass(req)) return route.abort();
      if (gate.reserved === req) {
        const headers = await req.allHeaders();
        if (!page || req.frame() !== page.mainFrame() || !isSavedRoute(page.url(), c.schema)) {
          gate.deny('wrong saved page'); return route.abort();
        }
        if (!gate.verifyWrite(req, headers)) return route.abort();
      }
      return route.continue(); // No arguments: transmit the unmodified browser request.
    });
    await context.routeWebSocket('**/*', ws => {
      const u = new URL(ws.url());
      if (u.protocol === 'wss:' && u.host === '127.0.0.1:18443' && !u.username && !u.password &&
          u.pathname === '/ws') ws.connectToServer();
      else { gate.deny('unexpected websocket'); ws.close(); }
    });
    page = await context.newPage();
    const onSavedPage = () => ensure(isSavedRoute(page.url(), c.schema), 'wrong saved page');
    context.on('page', () => { gate.deny('unexpected new page'); });
    page.setDefaultTimeout(18000);
    const route = '/v/admin/' + c.schema;
    stage = 'stock login page';
    await page.goto(ORIGIN + route, {waitUntil: 'domcontentloaded'});
    const password = page.locator('input[type=password][autocomplete=current-password]:visible');
    await password.waitFor();
    const form = page.locator('form').filter({has: password});
    const username = form.locator('input[autocomplete=username]:visible');
    ensure(await username.count() === 1 && await password.count() === 1, 'ambiguous login controls');
    await username.fill(c.username);
    await password.fill(c.password);
    gate.login = true;
    const [signed] = await Promise.all([
      page.waitForResponse(r => new URL(r.url()).pathname === '/api/auth:signIn', {timeout: 25000}),
      form.locator('button[type=submit]').click(),
    ]);
    ensure(signed.status() === 200 && !signed.request().redirectedFrom() && !signed.request().redirectedTo(), 'stock sign-in failed');
    gate.auth = (await signed.json())?.data?.token;
    ensure(typeof gate.auth === 'string' && gate.auth.length > 0 && !gate.fault, 'missing stock session');
    // Wait for the real frontend to store its session and leave the sign-in
    // view; never intercept a response, set a cookie or populate storage.
    await password.waitFor({state: 'hidden'});
    stage = 'open saved table';
    if (!isSavedRoute(page.url(), c.schema))
      await page.goto(ORIGIN + route, {waitUntil: 'domcontentloaded'});
    const rowFor = id => page.locator('tr[data-row-key="' + id + '"]');
    for (const id of [...c.selected, c.decoy]) {
      const row = rowFor(id);
      await row.getByText(c.title, {exact: true}).waitFor();
      ensure(await row.count() === 1, 'duplicate exact row key');
    }
    onSavedPage();
    const table = page.getByRole('table').filter({has: rowFor(c.decoy)});
    ensure(await table.count() === 1, 'ambiguous stock table');
    const selection = (id) => rowFor(id).locator('td.ant-table-selection-column');
    const checkedKeys = async () => {
      const rows = table.locator('tbody tr[data-row-key]:has(td.ant-table-selection-column input:checked)');
      const keys = [];
      for (const row of await rows.all()) keys.push(await row.getAttribute('data-row-key'));
      return keys.sort().join(',');
    };
    ensure(await checkedKeys() === '' && !gate.fault && !gate.attempts, 'unexpected starting selection');
    gate.setup = false;
    stage = 'check two exact rows';
    for (const id of c.selected) {
      onSavedPage();
      const cell = selection(id), hoverIndex = cell.locator('[aria-label^="table-index-"]');
      if (await hoverIndex.count() === 1) await hoverIndex.hover();
      else await cell.hover();
      const checkbox = cell.getByRole('checkbox');
      ensure(await checkbox.count() === 1 && await checkbox.isEnabled() && !await checkbox.isChecked(), 'missing stock checkbox');
      await checkbox.click(); // real Playwright pointer action; no DOM mutation
      ensure(await checkbox.isChecked(), 'checkbox did not become checked');
    }
    ensure(await checkedKeys() === [...c.selected].sort().join(',') &&
      !await selection(c.decoy).locator('input[type=checkbox]').isChecked() && !gate.fault && !gate.attempts,
      'selected rows differ');
    stage = 'stock confirmation';
    const action = page.getByRole('button', {name: c.button, exact: true});
    ensure(await action.count() === 1 && await action.isEnabled(), 'action not unique and enabled');
    onSavedPage();
    await action.click();
    const dialog = page.locator('.ant-modal-confirm:visible').filter({hasText: c.confirm.title});
    await dialog.getByText(c.confirm.title, {exact: true}).waitFor();
    await dialog.getByText(c.confirm.content, {exact: true}).waitFor();
    ensure(await dialog.count() === 1 && !gate.fault && !gate.attempts, 'missing exclusive confirmation');
    let raw = null;
    if (c.mode === 'cancel') {
      stage = 'cancel';
      onSavedPage();
      await dialog.getByRole('button', {name: /^(Cancel|Отмена|Отменить)$/i}).click();
    } else {
      stage = 'confirm exact mutation';
      const accept = dialog.getByRole('button', {name: /^(OK|ОК|Confirm|Да|Подтвердить)$/i});
      ensure(await accept.count() === 1 && await accept.isVisible() && await accept.isEnabled(), 'ambiguous confirm control');
      const pending = page.waitForResponse(r => gate.admitted === r.request(), {timeout: 22000});
      onSavedPage();
      gate.armed = true;
      const [response] = await Promise.all([pending, accept.click()]);
      ensure(response.status() === 200 && !response.request().redirectedTo() &&
        /^application\/json(?:;|$)/i.test(response.headers()['content-type'] || '') &&
        !response.headers()['content-disposition'], 'unacknowledged stock update');
      raw = await response.body();
      ensure(raw.length > 0 && raw.length <= 65536, 'unbounded response');
      responseRows(raw, c);
    }
    await dialog.waitFor({state: 'hidden'});
    onSavedPage();
    await context.close(); context = null;
    ensure(!gate.fault && !gate.armed && gate.logins === 1 && gate.attempts === (c.mode === 'cancel' ? 0 : 1), 'unverified request count');
    return raw || Buffer.from('{"cancelled":true}');
  } catch (_) {
    // Never log browser exceptions: they may include the form, request or token.
    throw new Error('Stock site browser: ' + stage + (gate.fault ? ' (' + gate.fault + ')' : '') + '; no retry');
  } finally {
    if (context) await context.close().catch(() => {});
    if (browser) await browser.close().catch(() => {});
  }
}
module.exports = {isSavedRoute, validateConfig, gateFor, exactWire, responseRows};
if (require.main === module) {
  (async () => {
    ensure(process.env.GITHUB_ACTIONS === 'true' && process.env.RUNNER_ENVIRONMENT === 'github-hosted' &&
      process.env.OTKRYTIE_TEST_VERIFY_HTTPS === '1', 'not the native synthetic smoke');
    const [chrome, ca] = process.argv.slice(2);
    // Trust only the public key of the HTTPS fixture; never global TLS suppression.
    const key = new X509Certificate(fs.readFileSync(ca)).publicKey;
    const pin = createHash('sha256').update(key.export({format: 'der', type: 'spki'})).digest('base64');
    const c = JSON.parse(fs.readFileSync(0, 'utf8'));
    const raw = await run(c, {chromium: require('playwright-core').chromium, chrome, pin});
    process.stdout.write(raw);
  })().catch(error => { process.stderr.write((String(error.message).startsWith('Stock site browser: ') ?
    error.message : 'Stock site browser: failed admission') + '\n'); process.exitCode = 1; });
}
