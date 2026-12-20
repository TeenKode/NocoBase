"use strict";
const byId = id => document.getElementById(id);
const form = byId("login");
const message = byId("message");
const dashboard = byId("dashboard");
let token = null;
let busy = false;
let runSerial = 0;
let pollTimer = null;
let sessionEpoch = 0;
let statusSerial = 0;
let offered = null;
const attemptedTargets = new Set();
const accessUnavailable = response => response.status === 401 || response.status === 403;
const exactVersion = value => typeof value === "string" && value.length <= 21 && value === value.trim()
  && /^0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/.test(value);
const services = {"otkrytie.service":"NocoBase","otkrytie-gateway.service":"HTTPS-шлюз","postgresql.service":"PostgreSQL"};
const states = {active:"Работает",inactive:"Остановлена",failed:"Ошибка",activating:"Запускается",deactivating:"Останавливается",reloading:"Перезапускается",maintenance:"Обслуживание",refreshing:"Обновляется"};
const events = {started:"Начато",updated:"Обновлено",rolled_back:"Выполнен откат",rollback_failed:"Ошибка отката"};
function setText(id, value) { byId(id).textContent = value; }
function formatTime(value) {
  if (typeof value !== "string" || !value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString("ru-RU");
}
function bytes(value) {
  return Number.isFinite(value) && value >= 0 ? (value / 1073741824).toLocaleString("ru-RU", {maximumFractionDigits:2}) + " ГиБ" : "—";
}
function cell(tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  return element;
}
function disableActions(disabled) {
  for (const button of document.querySelectorAll("#login-panel button, #dashboard button")) {
    if (button.id !== "logout") button.disabled = disabled;
  }
}
function clear(notice = "") {
  sessionEpoch += 1;
  runSerial += 1;
  if (pollTimer !== null) clearTimeout(pollTimer);
  pollTimer = null;
  busy = false;
  token = null;
  attemptedTargets.clear();
  setText("poll-state","");
  setText("request-state","");
  dashboard.hidden = true;
  byId("login-panel").hidden = false;
  for (const id of ["version","consistency","checked","history-message"]) setText(id,"—");
  for (const id of ["services","disk","history","operation-state","verification-state"]) byId(id).replaceChildren();
  clearRelease();
  form.reset();
  disableActions(false);
  message.textContent = notice;
}
function closeAccess() {
  const reminder = attemptedTargets.size ? " Не повторяйте запрос на установку до проверки состояния сервера." : "";
  clear("Не удалось подтвердить роль root. Войдите снова, когда панель будет доступна." + reminder);
}
const phases = {prepared:"Подготовка",isolated:"Доступ закрыт",backed_up:"Резервная копия создана",migrating:"Миграция",verified:"Проверено",committed:"Изменения зафиксированы",rolling_back:"Откат",rolled_back:"Откат завершён",rollback_failed:"Ошибка отката"};
const verificationLabels = {running:"Проверяется",interrupted:"Прервана",timeout:"Превышен таймаут",denied:"Нет полномочий",busy:"Другая операция",invalid_request:"Недопустимый запрос",verification_refused:"Проверка отклонена",insufficient_staging_space:"Недостаточно места для проверки",verified_compatible:"Подпись и совместимость проверены"};
function expectStatus(valid) {
  if (!valid) throw new Error("Неизвестный формат диагностики.");
}
function statusObject(value, optional=false) {
  if (optional && value === undefined) return {};
  expectStatus(value && typeof value === "object" && !Array.isArray(value));
  return value;
}
function statusLabel(labels, key, fallback) {
  if (key === undefined) return fallback;
  expectStatus(typeof key === "string" && key.length <= 64);
  return Object.hasOwn(labels, key) ? labels[key] : fallback;
}
function stateProjection(value) {
  if (value === undefined) return {availability:"unavailable",record:null};
  const {availability, record} = statusObject(value);
  if (availability === "available") return {availability, record:statusObject(record)};
  expectStatus((availability === "absent" || availability === "unavailable") && record === null);
  return {availability, record};
}
function statusTime(value) {
  expectStatus(typeof value === "string" && value.length <= 32 && value === value.trim()
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(value));
  const date = new Date(value);
  expectStatus(!Number.isNaN(date.getTime()) && date.toISOString().slice(0,19) === value.slice(0,19));
  return formatTime(value);
}
function transition(previous, target) {
  expectStatus(exactVersion(previous) && exactVersion(target));
  const [, fromMinor, fromPatch] = previous.split(".").map(Number);
  const [, toMinor, toPatch] = target.split(".").map(Number);
  expectStatus(toMinor > fromMinor || (toMinor === fromMinor && toPatch > fromPatch));
  return previous + " → " + target;
}
function projectStatus(value) {
  const data = statusObject(value);
  expectStatus(data.schema === 1);
  const version = exactVersion(data.installed_version) ? data.installed_version : null;
  const serviceStates = statusObject(data.services, true);
  const serviceLines = Object.entries(services).map(([unit, label]) =>
    [label, statusLabel(states, serviceStates[unit], "Не определено")]);
  const disks = statusObject(data.disk, true);
  const diskLines = [["application","Приложение"],["data","Данные"]].map(([key,label]) => {
    if (disks[key] == null) return [label, "Не определено"];
    const {available_bytes, total_bytes} = statusObject(disks[key]);
    expectStatus(Number.isFinite(available_bytes) && available_bytes >= 0
      && Number.isFinite(total_bytes) && total_bytes >= 0);
    return [label, bytes(available_bytes) + " свободно из " + bytes(total_bytes)];
  });
  const stagingStates = {present:"Обнаружены неподтверждённые объекты; требуется проверка администратора",none:"Не обнаружены",unavailable:"Состояние недоступно"};
  diskLines.push(["Остатки подготовки обновлений",
    statusLabel(stagingStates, statusObject(data.staging, true).state, "Состояние недоступно")]);

  const {availability, record:op} = stateProjection(data.operation);
  const operation = op
    ? [["Обновление",transition(op.previous, op.target)],
       ["Наблюдаемая фаза",statusLabel(phases, op.phase, "Неизвестная фаза")]]
    : [["Обновление",availability === "absent" ? "Нет сохранённой незавершённой операции" : "Состояние недоступно"]];
  const check = stateProjection(data.verification);
  let verification = [["Проверка выпуска",check.availability === "absent" ? "Сохранённых проверок нет" : "Состояние недоступно"]];
  if (check.record) {
    const result = check.record;
    expectStatus(exactVersion(result.target));
    verification = [["Проверка выпуска",result.target],
      ["Результат",statusLabel(verificationLabels, result.state, "Неизвестное состояние")],
      ["Начало",statusTime(result.started_at)],
      ["Завершение",result.state === "running" && result.finished_at === null ? "—" : statusTime(result.finished_at)]];
  }

  const history = data.history === undefined ? {state:"unavailable"} : statusObject(data.history);
  expectStatus(history.state === "available" || history.state === "absent" || history.state === "unavailable");
  const entries = history.entries === undefined && history.state !== "available" ? [] : history.entries;
  expectStatus(Array.isArray(entries) && entries.length <= 30 && (history.state === "available" || !entries.length));
  const rows = entries.map(entry => {
    const row = statusObject(entry);
    expectStatus(Object.keys(row).length === 4 && typeof row.event === "string" && Object.hasOwn(events, row.event));
    return [statusTime(row.time),events[row.event],transition(row.previous, row.target)];
  });
  return {
    text: {version:version ?? "Не определена",
      consistency:version && data.runtime_consistent === true
        ? "Запись версии согласуется с текущим выпуском" : "Не удалось подтвердить согласованность активного выпуска",
      checked:typeof data.checked_at === "string" && data.checked_at.length <= 32 ? formatTime(data.checked_at) : "—",
      "history-message":history.state === "available" ? (rows.length ? "" : "Записей нет")
        : history.state === "absent" ? "История ещё не создана" : "История недоступна"},
    lists: {services:serviceLines,disk:diskLines,"operation-state":operation,"verification-state":verification},
    rows,
  };
}
function render(data) {
  // Validate/project the entire response and build detached nodes before
  // replacing any part of the last successful snapshot.
  const view = projectStatus(data);
  const lists = Object.entries(view.lists).map(([id, lines]) =>
    [id, lines.flatMap(([label, text]) => [cell("dt",label),cell("dd",text)])]);
  const rows = view.rows.map(values => {
    const row = document.createElement("tr");
    for (const text of values) row.append(cell("td",text));
    return row;
  });
  for (const [id, text] of Object.entries(view.text)) setText(id,text);
  for (const [id, nodes] of lists) byId(id).replaceChildren(...nodes);
  byId("history").replaceChildren(...rows);
  byId("login-panel").hidden = true;
  dashboard.hidden = false;
}
function clearRelease() {
  offered = null;
  byId("apply-release").hidden = true;
  setText("release-state","Проверка не выполнялась.");
  for (const id of ["release-version","release-checked","release-notes"]) setText(id,"");
}
async function checkRelease() {
  const epoch = sessionEpoch;
  if (!token) return;
  clearRelease();
  setText("release-state","Проверяем GitHub…");
  try {
    const response = await fetch("/_otkrytie/updates/releases", {
      method:"POST",headers:{Authorization:"Bearer "+token},credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(35000)
    });
    if (epoch !== sessionEpoch) return;
    if (accessUnavailable(response)) { closeAccess(); return; }
    if (!response.ok) throw new Error("Диагностика временно недоступна.");
    const data = await response.json();
    if (epoch !== sessionEpoch) return;
    if (data?.schema !== 1) throw new Error("Неизвестный формат сведений о релизе.");
    const labels = {newer:"Найден более новый Preview",no_newer:"Более новых Preview не найдено",no_preview:"Опубликованных Preview нет",installed_unknown:"Установленная версия неизвестна",unavailable:"Не удалось проверить GitHub"};
    setText("release-state",Object.hasOwn(labels, data.state) ? labels[data.state] : "Не удалось проверить GitHub");
    setText("release-checked","Проверено: "+formatTime(data.checked_at));
    if (exactVersion(data.release?.version)) {
      const version = data.release.version;
      setText("release-version",version);
      setText("release-notes",typeof data.release.notes === "string" ? data.release.notes : "");
      if (data.state === "newer") {
        if (attemptedTargets.has(version)) {
          setText("release-state","Запрос на эту версию уже отправлялся в этой сессии. Повтор недоступен.");
        } else {
          offered = version;
          byId("apply-release").hidden = false;
        }
      }
    }
    message.textContent = "Проверка сведений о релизах завершена.";
  } catch {
    if (epoch !== sessionEpoch) return;
    setText("release-state","Проверка не выполнена.");
    throw new Error("Проверка релизов временно недоступна.");
  }
}
async function applyRelease() {
  const epoch = sessionEpoch;
  const target = offered;
  const authorization = token;
  if (!authorization || !exactVersion(target) || attemptedTargets.has(target)
      || !confirm("Установить версию " + target + "? Система может быть недоступна несколько минут.")
      || epoch !== sessionEpoch || offered !== target) return;

  // With no request identity in /status, an attempt cannot be reconciled
  // by matching a target, history entry, timestamp or VERSION.
  attemptedTargets.add(target);
  offered = null;
  byId("apply-release").hidden = true;
  setText("request-state","Отправляем запрос на установку версии " + target + "…");
  const unknown = "Приём запроса на установку версии " + target
    + " не подтверждён. Запрос мог быть принят. Не повторяйте его до проверки состояния сервера.";
  try {
    const response = await fetch("/_otkrytie/updates/releases", {
      method:"POST",headers:{Authorization:"Bearer "+authorization,"X-Otkrytie-Apply":target},credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(35000)
    });
    if (epoch !== sessionEpoch) return;
    if (accessUnavailable(response)) { closeAccess(); return; }
    if (response.status !== 202) { setText("request-state",unknown); return; }
    const ack = await response.json();
    if (epoch !== sessionEpoch) return;
    const accepted = ack?.schema === 1 && ack.state === "started" && ack.target === target
      && Object.keys(ack).length === 3;
    setText("request-state",accepted
      ? "Сервер принял запрос на установку версии " + target + ". Это не подтверждение завершения."
      : unknown);
  } catch {
    if (epoch === sessionEpoch) setText("request-state",unknown);
  }
}
async function refresh({quiet=false}={}) {
  const epoch = sessionEpoch;
  if (!token) return;
  const serial = ++statusSerial;
  const current = () => epoch === sessionEpoch && serial === statusSerial;
  try {
    const response = await fetch("/_otkrytie/updates/status", {
      method:"POST",headers:{Authorization:"Bearer "+token},credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(25000)
    });
    if (!current()) return;
    if (accessUnavailable(response)) { closeAccess(); return; }
    if (!response.ok) throw new Error("Диагностика временно недоступна.");
    const data = await response.json();
    if (!current()) return;
    render(data);
    setText("poll-state","");
    if (!quiet) message.textContent = "Сведения обновлены.";
  } catch {
    if (!current()) return;
    setText("poll-state","Свежие сведения недоступны. Показаны данные последней успешной проверки.");
    throw new Error("Диагностика временно недоступна.");
  }
}
function schedulePoll() {
  if (pollTimer !== null) clearTimeout(pollTimer);
  pollTimer = null;
  if (!token || !byId("auto-refresh").checked || document.hidden) return;
  const epoch = sessionEpoch;
  const scheduled = setTimeout(() => {
    if (epoch !== sessionEpoch || pollTimer !== scheduled) return;
    pollTimer = null;
    if (!token || busy || document.hidden || !byId("auto-refresh").checked) {
      schedulePoll();
      return;
    }
    void run(() => refresh({quiet:true}), {quiet:true});
  },15000);
  pollTimer = scheduled;
}
async function run(task, {quiet=false}={}) {
  if (busy) return;
  busy = true;
  const epoch = sessionEpoch;
  const serial = ++runSerial;
  const current = () => epoch === sessionEpoch && serial === runSerial;
  if (!quiet) disableActions(true);
  try { await task(); }
  catch (error) { if (current() && !quiet) message.textContent = error?.message || "Запрос не выполнен."; }
  finally {
    if (!current()) return;
    busy = false;
    if (!quiet) {
      form.elements.password.value = "";
      disableActions(false);
    }
    schedulePoll();
  }
}
form.addEventListener("submit", event => {
  event.preventDefault();
  if (token) return;
  void run(async () => {
    const epoch = sessionEpoch;
    message.textContent = "Проверяем полномочия…";
    let data;
    const body = JSON.stringify({account:form.elements.account.value,password:form.elements.password.value});
    form.elements.password.value = "";
    try {
      const response = await fetch("/api/auth:signIn", {
        method:"POST",headers:{"Content-Type":"application/json","X-Authenticator":"basic"},
        body,
        credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(12000)
      });
      if (epoch !== sessionEpoch) return;
      if (!response.ok) throw new Error("Вход не выполнен.");
      ({data} = await response.json());
    } catch {
      if (epoch !== sessionEpoch) return;
      throw new Error("Вход не выполнен.");
    }
    if (epoch !== sessionEpoch) return;
    if (typeof data?.token !== "string" || !data.token) throw new Error("Сессия не получена.");
    token = data.token;
    try { await refresh(); }
    catch {
      if (epoch === sessionEpoch) clear("Диагностика временно недоступна. Войдите снова.");
    }
  });
});
byId("refresh").addEventListener("click", () => run(refresh));
byId("apply-release").addEventListener("click", () => run(applyRelease));
byId("auto-refresh").addEventListener("change", schedulePoll);
document.addEventListener("visibilitychange", schedulePoll);
byId("check-release").addEventListener("click", () => run(checkRelease));
byId("logout").addEventListener("click", () => clear("Локальная сессия панели очищена."));


// Independent journal session: no dependency on native ACL or dashboard.
function initOperationLog() {
  const form = byId("log-connect"), view = byId("log-view"), output = byId("log-output"),
    copy = byId("log-copy"), status = byId("log-message"), keyInput = byId("log-key");
  const labels = {...phases,...events};
  let grant = null, timer = null, pending = null, epoch = 0;
  const cancel = () => {if(timer !== null) clearTimeout(timer); timer = null;};
  function disconnect(message="Журнал отключён.") {
    ++epoch; cancel(); pending?.abort(); pending = null; grant = null;
    form.reset(); keyInput.value = ""; output.textContent = ""; copy.disabled = true;
    byId("log-refresh").disabled = false; view.hidden = true; form.hidden = false;
    status.textContent = message;
  }
  function schedule(delay) {
    cancel();
    if(grant && !document.hidden) timer = setTimeout(()=>{timer=null;void refresh();},delay);
  }
  function format(data) {
    if(data?.schema!==1 || data.apply_enabled!==false || !Array.isArray(data.entries) || data.entries.length>100)
      throw Error("Invalid log");
    return data.entries.map(row=>{
      const version = v => typeof v==="string" && /^0\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/.test(v);
      if(!row || !Object.hasOwn(labels,row.event) || typeof row.time!=="string"
        || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00$/.test(row.time)
        || !Number.isFinite(Date.parse(row.time)) || !version(row.previous) || !version(row.target)) throw Error("Invalid row");
      return formatTime(row.time)+"  "+labels[row.event]+"  "+row.previous+" → "+row.target;
    }).join("\n");
  }
  async function refresh() {
    if(!grant || pending || document.hidden) return;
    cancel();
    const current=epoch, controller=new AbortController();
    pending=controller; byId("log-refresh").disabled=true;
    let delay=3000;
    try {
      const response=await fetch("/_otkrytie/updates/log",{
        method:"POST",headers:{Authorization:"UpdateLog "+grant.key,"X-Otkrytie-Operation":grant.operation},
        credentials:"omit",cache:"no-store",redirect:"error",
        signal:AbortSignal.any([controller.signal,AbortSignal.timeout(12000)])
      });
      if(current!==epoch) return;
      if(response.status===403){disconnect("Разрешение истекло, отозвано или недействительно.");return;}
      if(!response.ok) throw Error("Unavailable");
      const data=await response.json();
      if(current!==epoch) return;
      const text=format(data), oldScroll=output.scrollTop;
      output.textContent=text; copy.disabled=!text;
      output.scrollTop=byId("log-autoscroll").checked?output.scrollHeight:oldScroll;
      status.textContent=text?"Журнал подключён. Обновление каждые 3 секунды.":"Журнал подключён. Записей пока нет.";
    } catch {
      if(current!==epoch) return;
      delay=10000;
      status.textContent="Нет связи с журналом. Повтор через 10 секунд; записи могут быть устаревшими.";
    } finally {
      if(current===epoch){pending=null;byId("log-refresh").disabled=false;schedule(delay);}
    }
  }
  form.addEventListener("submit",event=>{
    event.preventDefault();
    if(grant) return;
    const operation=byId("log-operation").value,key=keyInput.value;
    keyInput.value="";
    if(!/^[a-f0-9]{32}$/.test(operation)||!/^[A-Za-z0-9_-]{43}$/.test(key)){
      status.textContent="Некорректный идентификатор или ключ.";return;
    }
    ++epoch;grant={operation,key};form.reset();form.hidden=true;view.hidden=false;
    status.textContent="Подключение…";void refresh();
  });
  byId("log-refresh").addEventListener("click",()=>void refresh());
  byId("log-disconnect").addEventListener("click",()=>disconnect());
  copy.addEventListener("click",async()=>{
    if(!grant||!output.textContent)return;
    const current=epoch;
    try{await navigator.clipboard.writeText(output.textContent);
      if(current===epoch)status.textContent="Очищенный журнал скопирован.";
    }catch{if(current===epoch)status.textContent="Копирование недоступно. Выделите текст вручную.";}
  });
  document.addEventListener("visibilitychange",()=>{if(document.hidden)cancel();else if(grant)void refresh();});
  window.addEventListener("pagehide",()=>disconnect(""));
}
initOperationLog();
