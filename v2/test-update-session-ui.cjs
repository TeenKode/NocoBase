const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

function fixture() {
  const elements = new Map(), calls = [], timers = new Map(), confirmations = [];
  let timerId = 0;
  function node(id) {
    const handlers = {};
    return {
      id, handlers, elements: {password: {value: ''}, account: {value: 'admin'}},
      hidden: false, checked: false, children: [], ownText: '',
      get textContent() {return this.ownText + this.children.map(child => child.textContent).join(' ');},
      set textContent(value) {this.ownText = String(value); this.children = [];},
      addEventListener(event, fn) {handlers[event] = fn;},
      emit(event) {return handlers[event]?.({preventDefault() {}});},
      reset() {this.elements.password.value = '';},
      replaceChildren(...children) {this.ownText = ''; this.children = children;},
      append(child) {this.children.push(child);},
    };
  }
  function el(id) {
    if (!elements.has(id)) elements.set(id, node(id));
    return elements.get(id);
  }
  const document = {getElementById: el, addEventListener() {}, createElement: node,
    querySelectorAll: () => ['logout', 'check-release', 'submit', 'apply-release', 'refresh'].map(el), hidden: false};
  const context = vm.createContext({document, window: {addEventListener() {}}, AbortSignal, AbortController,
    navigator: {}, confirm: text => {confirmations.push(text); return context.confirmed !== false;},
    setTimeout: (run, delay) => {timers.set(++timerId, {run, delay}); return timerId;},
    clearTimeout: id => timers.delete(id), fetch: (url, options) => {
      calls.push([url, options]);
      return context.respond(url, options);
    }});
  const evalUI = code => vm.runInContext(code, context);
  evalUI(fs.readFileSync(path.join(__dirname, 'update-web.js'), 'utf8'));
  evalUI('token = "old-token"');
  return {el, context, calls, timers, confirmations, evalUI, check: () => evalUI('checkRelease()'),
    clear: () => evalUI('clear()')};
}
function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => {resolve = yes; reject = no;});
  return {promise, resolve, reject};
}
const release = {schema: 1, state: 'newer', checked_at: '2026-12-04T00:00:00Z',
  release: {version: '0.1.2', notes: 'private old result'}};

test('old release response after logout is ignored, including 403', async () => {
  for (const status of [200, 403]) {
    const f = fixture(), pending = deferred();
    f.context.respond = () => pending.promise;
    const task = f.check();
    f.clear();
    vm.runInContext('token = "new-token"', f.context);
    pending.resolve({status, ok: status === 200, json: async () => release});
    await task;
    assert.equal(f.el('release-state').textContent, 'Проверка не выполнялась.');
    assert.equal(f.el('release-notes').textContent, '');
    assert.equal(vm.runInContext('token', f.context), 'new-token');
  }
});

test('logout stays enabled during check and an old 403 cannot end a new login', async () => {
  const f = fixture(), oldRelease = deferred(), newStatus = deferred();
  f.context.respond = url => {
    if (url.endsWith('/releases')) return oldRelease.promise;
    if (url === '/api/auth:signIn') return Promise.resolve({ok: true, json: async () => ({data: {token: 'new-token'}})});
    if (url.endsWith('/status')) return newStatus.promise;
    throw Error('unexpected request');
  };
  f.el('check-release').emit('click');
  assert.equal(f.el('logout').disabled, undefined);
  assert.equal(f.el('check-release').disabled, true);
  f.el('logout').emit('click');
  f.el('login').emit('submit');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(vm.runInContext('token', f.context), 'new-token');
  oldRelease.resolve({status: 403, ok: false});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(vm.runInContext('token', f.context), 'new-token');
  assert.equal(f.el('submit').disabled, true);
  newStatus.resolve({status: 200, ok: true, json: async () => ({schema: 1})});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(f.el('dashboard').hidden, false);
  assert.equal(f.el('submit').disabled, false);
});

test('logout while JSON is being read or network fails ignores stale data and errors', async () => {
  for (const reject of [false, true]) {
    const f = fixture(), pending = deferred();
    f.context.respond = () => reject ? pending.promise : Promise.resolve({status: 200, ok: true, json: () => pending.promise});
    const task = f.check();
    await Promise.resolve();
    f.clear();
    if (reject) pending.reject(Error('old failure')); else pending.resolve(release);
    await task;
    assert.equal(f.el('release-notes').textContent, '');
    assert.equal(f.el('release-state').textContent, 'Проверка не выполнялась.');
  }
});

test('current release and current access denial are still handled', async () => {
  const f = fixture();
  f.context.respond = async () => ({status: 200, ok: true, json: async () => release});
  await f.check();
  assert.equal(f.el('release-version').textContent, '0.1.2');
  assert.equal(f.el('release-notes').textContent, 'private old result');
  f.context.respond = async () => ({status: 403, ok: false});
  await f.check();
  assert.match(f.el('message').textContent, /роль root/);
  assert.equal(vm.runInContext('token', f.context), null);
});

test('status renders only a safe staging summary and handles unavailable or old servers', () => {
  const f = fixture();
  for (const [input, expected] of [
    [{state: 'present'}, 'Обнаружены неподтверждённые объекты; требуется проверка администратора'],
    [{state: 'none'}, 'Не обнаружены'],
    [{state: 'unavailable'}, 'Состояние недоступно'],
    [undefined, 'Состояние недоступно'],
  ]) {
    f.context.input = input;
    f.evalUI('render({schema: 1, staging: input, history: {state: "absent"}})');
    const lines = f.el("disk").children;
    const index = lines.findIndex(el => el.textContent === "Остатки подготовки обновлений");
    assert.ok(index >= 0);
    assert.equal(lines[index + 1].textContent, expected);
  }
});

const STATUS = '/_otkrytie/updates/status';
const RELEASES = '/_otkrytie/updates/releases';
const SIGN_IN = '/api/auth:signIn';
const TARGET = release.release.version;
const NEXT = '0.1.3';
const PRIVATE_REPLY = 'raw private server exception';
const ack = (target = TARGET) => ({schema: 1, state: 'started', target});
const json = (status, data) => ({status, ok: status >= 200 && status < 300, json: async () => data});
const observed = (changes = {}) => ({schema: 1, installed_version: TARGET, runtime_consistent: true,
  operation: {availability: 'absent', record: null}, history: {state: 'absent'}, ...changes});
const flush = () => new Promise(resolve => setImmediate(resolve));
const attemptText = f => f.el('request-state').textContent;
const writeCalls = f => f.calls.filter(([, options]) => options.headers['X-Otkrytie-Apply']);
function signIn(f) {
  f.el('login').elements.password.value = 'synthetic-password';
  f.el('login').emit('submit');
  assert.equal(f.el('login').elements.password.value, '');
}
function assertRead(url, options, token, route) {
  assert.equal(url, route);
  assert.equal(options.method, 'POST');
  assert.equal(options.headers.Authorization, `Bearer ${token}`);
  assert.equal(options.credentials, 'omit');
  assert.equal(options.cache, 'no-store');
  assert.equal(options.redirect, 'error');
  assert.equal(options.body, undefined);
  assert.ok(options.signal instanceof AbortSignal);
}
function assertNoVerdict(f) {
  const texts = attemptText(f) + ' ' + f.el('message').textContent;
  assert.doesNotMatch(texts, /обновлени[ея].*(?:завершено|не выполнено|запущено)|идёт обновление/i);
  assert.ok(!texts.includes(PRIVATE_REPLY));
}

test('confirmed exact-version 202 establishes acceptance only; same-session recheck cannot resend', async () => {
  const f = fixture(), pending = deferred();
  f.context.respond = (url, options) => options.headers['X-Otkrytie-Apply'] ? pending.promise : json(200, release);
  await f.el('check-release').emit('click');
  assert.equal(f.el('apply-release').hidden, false);
  f.context.confirmed = false;
  await f.el('apply-release').emit('click');
  assert.equal(writeCalls(f).length, 0);
  assert.equal(f.el('apply-release').hidden, false);
  f.context.confirmed = true;
  const sending = f.el('apply-release').emit('click');
  await f.el('apply-release').emit('click');
  assert.match(attemptText(f), /Отправляем запрос/);
  assert.equal(f.el('apply-release').hidden, true);
  assert.equal(writeCalls(f).length, 1);
  const [[url, options]] = writeCalls(f);
  assertRead(url, options, 'old-token', RELEASES);
  assert.equal(options.headers['X-Otkrytie-Apply'], TARGET);
  assert.match(f.confirmations[1], /Установить версию 0\.1\.2\?/);
  pending.resolve(json(202, ack()));
  await sending;
  const accepted = attemptText(f);
  assert.match(accepted, /Сервер принял запрос.+Это не подтверждение завершения/);
  await f.el('check-release').emit('click');
  assert.match(f.el('release-state').textContent, /Повтор недоступен/);
  assert.equal(f.el('apply-release').hidden, true);
  await f.el('apply-release').emit('click');
  assert.equal(writeCalls(f).length, 1);
  assert.equal(attemptText(f), accepted);
  assertNoVerdict(f);
});

test('stale same-target rollback, unavailable state and coherent version are only server observations', async () => {
  const f = fixture();
  f.context.respond = () => json(200, release);
  await f.check();
  f.context.respond = () => json(202, ack());
  await f.el('apply-release').emit('click');
  const accepted = attemptText(f);
  const stale = {state: 'available', entries: [{event: 'rolled_back', previous: '0.1.1', target: TARGET,
    time: '2026-12-04T00:00:00Z'}]};
  f.context.respond = () => json(200, observed({history: stale, runtime_consistent: false,
    operation: {availability: 'available', record: {previous: '0.1.1', target: TARGET, phase: 'migrating'}}}));
  await f.el('refresh').emit('click');
  assert.match(f.el('history').textContent, /Выполнен откат/);
  assert.match(f.el('operation-state').textContent, /Наблюдаемая фаза Миграция/);
  assert.match(f.el('consistency').textContent, /Не удалось подтвердить/);
  for (const [runtime, operation] of [[false, {availability: 'unavailable', record: null}],
    ['true', {availability: 'absent', record: null}], [false, undefined]]) {
    f.context.respond = () => json(200, observed({runtime_consistent: runtime, operation}));
    await f.el('refresh').emit('click');
    assert.equal(f.el('version').textContent, TARGET);
    assert.match(f.el('consistency').textContent, /Не удалось подтвердить/);
    assert.match(f.el('operation-state').textContent,
      runtime === 'true' ? /Нет сохранённой незавершённой операции/ : /Состояние недоступно/);
    assert.equal(attemptText(f), accepted);
    assertNoVerdict(f);
  }
  f.context.respond = () => json(200, observed({installed_version: TARGET + '\n'}));
  await f.el('refresh').emit('click');
  assert.equal(f.el('version').textContent, 'Не определена');
  assert.match(f.el('consistency').textContent, /Не удалось подтвердить/);
  f.context.respond = () => json(200, observed({operation: {availability: 'unavailable', record: null}}));
  await f.el('refresh').emit('click');
  assert.match(f.el('consistency').textContent, /Запись версии согласуется с текущим выпуском/);
  assert.match(f.el('operation-state').textContent, /Состояние недоступно/);
  assert.equal(attemptText(f), accepted);
  f.context.respond = () => json(200, observed());
  await f.el('refresh').emit('click');
  assert.match(f.el('consistency').textContent, /Запись версии согласуется с текущим выпуском/);
  assert.match(f.el('operation-state').textContent, /Нет сохранённой незавершённой операции/);
  assert.equal(attemptText(f), accepted);
  f.context.respond = () => json(503, {message: PRIVATE_REPLY});
  await f.el('refresh').emit('click');
  assert.match(f.el('poll-state').textContent, /Свежие сведения недоступны/);
  assert.equal(attemptText(f), accepted);
  assert.equal(writeCalls(f).length, 1);
  assertNoVerdict(f);
});

test('malformed, incompatible, refused and lost apply ACKs stay unknown without retransmission', async () => {
  const scenarios = [
    ['malformed JSON', () => ({status: 202, json: async () => {throw SyntaxError(PRIVATE_REPLY);}})],
    ['null JSON', () => json(202, null)],
    ['wrong target', () => json(202, ack(NEXT))],
    ['wrong schema', () => json(202, {...ack(), schema: '1'})],
    ['wrong state', () => json(202, {...ack(), state: 'completed'})],
    ['unexpected field', () => json(202, {...ack(), message: PRIVATE_REPLY})],
    ['not 202', () => json(200, ack())],
    ['conflict', () => json(409, {message: PRIVATE_REPLY})],
    ['unavailable', () => json(503, {message: PRIVATE_REPLY})],
    ['timeout', () => {throw new DOMException(PRIVATE_REPLY, 'TimeoutError');}],
    ['lost connection', () => Promise.reject(TypeError(PRIVATE_REPLY))],
  ];
  for (const [label, server] of scenarios) {
    const f = fixture();
    f.context.respond = () => json(200, release);
    await f.check();
    f.context.respond = server;
    await f.el('apply-release').emit('click');
    assert.match(attemptText(f), /не подтверждён\. Запрос мог быть принят\. Не повторяйте/, label);
    const unknown = attemptText(f);
    f.context.respond = url => url === STATUS ? json(200, observed()) : json(200, release);
    await f.el('refresh').emit('click');
    await f.el('check-release').emit('click');
    assert.equal(f.el('apply-release').hidden, true, label);
    await f.el('apply-release').emit('click');
    assert.equal(writeCalls(f).length, 1, label);
    assert.equal(attemptText(f), unknown, label);
    assertNoVerdict(f);
  }
});

test('current 401/403 from status or apply scrubs privileged view without an update verdict', async () => {
  for (const denial of [401, 403]) {
    for (const action of ['apply-release', 'refresh']) {
      const f = fixture();
      f.context.respond = url => url === STATUS ? json(200, observed({history: {state: 'available',
        entries: [{event: 'updated', time: '2026-12-04T00:00:00+00:00', previous: '0.1.1', target: TARGET}]}})) : json(200, release);
      await f.el('refresh').emit('click');
      await f.check();
      if (action === 'refresh') {
        f.context.respond = () => json(202, ack());
        await f.el('apply-release').emit('click');
      }
      let parsed = false;
      f.context.respond = () => ({status: denial, ok: false, json: async () => {parsed = true; return {message: PRIVATE_REPLY};}});
      await f.el(action).emit('click');
      assert.equal(parsed, false);
      assert.equal(f.evalUI('token'), null);
      assert.equal(f.el('dashboard').hidden, true);
      assert.equal(f.el('login-panel').hidden, false);
      assert.equal(attemptText(f), '');
      assert.equal(f.el('version').textContent, '—');
      assert.equal(f.el('history').textContent, '');
      assert.equal(f.el('release-notes').textContent, '');
      assert.match(f.el('message').textContent, /Не удалось подтвердить роль root.+Не повторяйте запрос/);
      assertNoVerdict(f);
    }
  }
});

test('late apply/status successes, denials, JSON and transport failures cannot affect a newer login', async () => {
  for (const priorAction of ['apply-release', 'refresh']) {
    for (const stage of ['response', 'body', 'denial', 'transport']) {
      const f = fixture(), old = deferred(), currentStatus = deferred();
      const oldData = priorAction === 'apply-release' ? ack() : observed({installed_version: '0.9.9'});
      const oldCode = priorAction === 'apply-release' ? 202 : 200;
      let oldJSON = false;
      f.context.respond = () => json(200, release);
      await f.check();
      f.context.respond = (url, options) => {
        if (url === SIGN_IN) return json(200, {data: {token: 'new-token'}});
        if (options.headers.Authorization === 'Bearer new-token') return currentStatus.promise;
        return stage === 'body' ? {status: oldCode, ok: true, json: () => {oldJSON = true; return old.promise;}} : old.promise;
      };
      const oldAction = f.el(priorAction).emit('click');
      await flush();
      if (stage === 'body') assert.equal(oldJSON, true);
      f.el('logout').emit('click');
      signIn(f);
      await flush();
      assert.equal(f.el('submit').disabled, true);
      assert.equal(f.evalUI('token'), 'new-token');
      const loginText = f.el('message').textContent;
      if (stage === 'transport') old.reject(Error(PRIVATE_REPLY));
      else if (stage === 'denial') old.resolve(json(403, {message: PRIVATE_REPLY}));
      else if (stage === 'response') old.resolve(json(oldCode, oldData));
      else old.resolve(oldData);
      await oldAction;
      assert.equal(f.el('message').textContent, loginText);
      assert.equal(f.el('submit').disabled, true);
      assert.equal(f.evalUI('token'), 'new-token');
      assert.equal(f.el('version').textContent, '—');
      assert.equal(attemptText(f), '');
      currentStatus.resolve(json(200, observed({installed_version: NEXT})));
      await flush();
      assert.equal(f.el('version').textContent, NEXT);
      assert.equal(f.el('submit').disabled, false);
    }
  }
});

test('an old apply body cannot replace a newer session’s own acknowledged request', async () => {
  const f = fixture(), oldBody = deferred();
  f.context.respond = () => json(200, release);
  await f.check();
  f.context.respond = () => ({status: 202, json: () => oldBody.promise});
  const oldAction = f.el('apply-release').emit('click');
  await flush();
  f.el('logout').emit('click');
  f.context.respond = (url, options) => {
    if (url === SIGN_IN) return json(200, {data: {token: 'new-token'}});
    assert.equal(options.headers.Authorization, 'Bearer new-token');
    if (url === STATUS) return json(200, observed());
    return options.headers['X-Otkrytie-Apply'] ? json(202, ack(NEXT))
      : json(200, {...release, release: {version: NEXT, notes: 'current preview'}});
  };
  signIn(f);
  await flush();
  await f.el('check-release').emit('click');
  await f.el('apply-release').emit('click');
  const newAccepted = attemptText(f);
  assert.match(newAccepted, /Сервер принял запрос.+0\.1\.3/);
  oldBody.resolve(ack());
  await oldAction;
  assert.equal(attemptText(f), newAccepted);
  assert.equal(writeCalls(f).length, 2);
});

test('cancelled queued poll cannot acquire a new bearer, repaint or clear current timer; polling is read-only', async () => {
  const f = fixture();
  f.el('auto-refresh').checked = true;
  f.evalUI('schedulePoll()');
  const [oldTimer] = f.timers.values();
  f.el('logout').emit('click');
  f.context.respond = (url, options) => {
    if (url === SIGN_IN) return json(200, {data: {token: 'new-token'}});
    assertRead(url, options, 'new-token', STATUS);
    return json(200, observed({installed_version: NEXT}));
  };
  signIn(f);
  await flush();
  const [[id, currentTimer]] = f.timers;
  const priorCalls = f.calls.length;
  assert.equal(currentTimer.delay, 15000);
  oldTimer.run();
  await flush();
  assert.equal(f.calls.length, priorCalls);
  assert.equal(f.timers.size, 1);
  assert.equal(f.timers.get(id), currentTimer);
  f.timers.delete(id); // A native timer is no longer queued when its callback starts.
  currentTimer.run();
  await flush();
  assert.equal(f.calls.length, priorCalls + 1);
  assert.equal(writeCalls(f).length, 0);
  assert.equal(f.el('version').textContent, NEXT);
  assert.equal(f.timers.size, 1);
});

test('older diagnostic completion within the same generation cannot replace or invalidate newer status', async () => {
  for (const olderDenied of [false, true]) {
    const f = fixture(), older = deferred();
    f.context.respond = () => older.promise;
    const oldRefresh = f.evalUI('refresh()');
    f.context.respond = () => json(200, observed({installed_version: NEXT}));
    await f.evalUI('refresh()');
    older.resolve(olderDenied ? json(403, {message: PRIVATE_REPLY}) : json(200, observed()));
    await oldRefresh;
    assert.equal(f.el('version').textContent, NEXT);
    assert.equal(f.el('poll-state').textContent, '');
    assert.equal(f.evalUI('token'), 'old-token');
  }
});

test('a malformed nested projection preserves every field and node of the last valid snapshot', async () => {
  const f = fixture();
  const time = '2026-12-04T00:00:00+00:00';
  const row = {time, event: 'rolled_back', previous: '0.1.1', target: TARGET};
  const prior = observed({installed_version: '0.1.1', checked_at: time,
    services: {'otkrytie.service': 'active'},
    disk: {application: {total_bytes: 8589934592, available_bytes: 4294967296}, data: null},
    staging: {state: 'none'}, history: {state: 'available', entries: [row]},
    operation: {availability: 'available', record: {previous: row.previous, target: TARGET, phase: 'migrating'}},
    verification: {availability: 'available', record: {target: TARGET, state: 'running', started_at: time, finished_at: null}}});
  f.context.respond = url => url === STATUS ? json(200, prior) : json(200, release);
  await f.el('refresh').emit('click');
  await f.check();
  f.context.respond = () => json(202, ack());
  await f.el('apply-release').emit('click');
  const accepted = attemptText(f);
  const ids = ['version', 'consistency', 'checked', 'services', 'disk', 'history-message', 'history',
    'operation-state', 'verification-state'];
  const original = ids.map(id => [f.el(id).textContent, f.el(id).children]);
  assert.equal(original[0][0], '0.1.1');
  assert.match(f.el('history').textContent, /Выполнен откат/);
  assert.match(f.el('operation-state').textContent, /Миграция/);
  assert.match(f.el('verification-state').textContent, /Проверяется/);
  const impostor = observed({installed_version: '0.9.99', checked_at: '2026-12-05T00:00:00+00:00',
    services: {'otkrytie.service': 'inactive'}, disk: {application: {total_bytes: 1000, available_bytes: 100}},
    staging: {state: 'present'}, history: {state: 'available', entries: [row]}});
  const red = [
    {history: {state: 'available', entries: [null]}},
    {history: {state: 'available', entries: {0: row, length: 1}}},
    {history: {state: 'available', entries: [...Array(30).fill(row), row]}},
    {history: {state: 'available', entries: [row, {...row, target: {toString: null}}]}},
    {history: {state: 'available', entries: [{...row, time: '2026-11-31T00:00:00+00:00'}]}},
    {history: {state: 'available', entries: [{...row, raw: PRIVATE_REPLY}]}},
    {history: {state: 'unavailable', entries: [row]}},
    {history: {state: 'absent', entries: [row]}},
    {services: {'otkrytie.service': {toString: null}}},
    {staging: {state: {toString: null}}},
    {disk: {application: []}},
    {operation: {availability: 'available', record: {previous: row.previous, target: TARGET, phase: {toString: null}}}},
    {operation: {availability: 'unavailable', record: prior.operation.record}},
    {verification: {availability: 'available', record: {...prior.verification.record, state: {toString: null}}}},
  ];
  for (const change of red) {
    f.context.respond = () => json(200, {...impostor, ...change});
    await f.el('refresh').emit('click');
    assert.match(f.el('poll-state').textContent, /Показаны данные последней успешной проверки/);
    ids.forEach((id, index) => {
      assert.equal(f.el(id).textContent, original[index][0], id);
      assert.equal(f.el(id).children, original[index][1], id);
    });
    assert.equal(attemptText(f), accepted);
    assert.equal(writeCalls(f).length, 1);
    assertNoVerdict(f);
  }
  f.context.respond = () => json(200, release);
  await f.el('check-release').emit('click');
  assert.equal(f.el('apply-release').hidden, true);
  await f.el('apply-release').emit('click');
  assert.equal(writeCalls(f).length, 1);
  f.context.respond = () => json(200, observed({installed_version: TARGET,
    operation: {availability: 'unavailable', record: null}, history: {state: 'unavailable', entries: []}}));
  await f.el('refresh').emit('click');
  assert.equal(f.el('version').textContent, TARGET);
  assert.match(f.el('consistency').textContent, /Запись версии согласуется/);
  assert.match(f.el('operation-state').textContent, /Состояние недоступно/);
  assert.equal(f.el('history').textContent, '');
  assert.equal(f.el('poll-state').textContent, '');
  assert.equal(attemptText(f), accepted);
  assert.equal(writeCalls(f).length, 1);
  assertNoVerdict(f);
});
