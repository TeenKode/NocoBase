const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

function fixture() {
  const elements = new Map();
  function el(id) {
    if (!elements.has(id)) {const handlers = {}; elements.set(id, {
      id, handlers, elements: {password: {value: ''}, account: {value: 'admin'}},
      textContent: '', hidden: false, checked: false,
      addEventListener(event, fn) {handlers[event] = fn;},
      emit(event) {return handlers[event]?.({preventDefault() {}});},
      reset() {}, replaceChildren() {}, append() {},
    });}
    return elements.get(id);
  }
  const document = {getElementById: el, addEventListener() {},
    createElement: () => ({append() {}, textContent: ''}),
    querySelectorAll: () => [el('logout'), el('check-release'), el('submit')], hidden: false};
  const context = vm.createContext({document, window: {addEventListener() {}}, AbortSignal, AbortController,
    navigator: {}, setTimeout, clearTimeout, fetch: (...args) => context.respond(...args)});
  vm.runInContext(fs.readFileSync(path.join(__dirname, 'update-web.js'), 'utf8'), context);
  vm.runInContext('token = "old-token"', context);
  return {el, context, check: () => vm.runInContext('checkRelease()', context),
    clear: () => vm.runInContext('clear()', context)};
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
  vm.runInContext('globalThis.rows = []; pair = (parent, label, value) => rows.push([label, value]);', f.context);
  for (const [input, expected] of [
    [{state: 'present'}, 'Обнаружены неподтверждённые объекты; требуется проверка администратора'],
    [{state: 'none'}, 'Не обнаружены'],
    [{state: 'unavailable'}, 'Состояние недоступно'],
    [undefined, 'Состояние недоступно'],
  ]) {
    f.context.input = input;
    vm.runInContext('rows.length = 0; render({staging: input, history: {state: "absent"}})', f.context);
    const row = vm.runInContext('rows.find(row => row[0] === "Остатки подготовки обновлений")', f.context);
    assert.equal(row[1], expected);
  }
});
