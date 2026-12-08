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
let offered = null;
let applying = null;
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
function pair(parent, label, value) {
  for (const [tag, text] of [["dt",label],["dd",value]]) {
    const element = document.createElement(tag);
    element.textContent = text;
    parent.append(element);
  }
}
function clear() {
  sessionEpoch += 1;
  if (pollTimer !== null) clearTimeout(pollTimer);
  pollTimer = null;
  setText("poll-state","");
  dashboard.hidden = true;
  byId("login-panel").hidden = false;
  token = null;
  applying = null;
  for (const id of ["version","consistency","checked","history-message"]) setText(id,"—");
  for (const id of ["services","disk","history","operation-state","verification-state"]) byId(id).replaceChildren();
  clearRelease();
  form.reset();
}
const phases = {prepared:"Подготовка",isolated:"Доступ закрыт",backed_up:"Резервная копия создана",migrating:"Миграция",verified:"Проверено",committed:"Изменения зафиксированы",rolling_back:"Откат",rolled_back:"Откат завершён",rollback_failed:"Ошибка отката"};
const verificationLabels = {running:"Проверяется",interrupted:"Прервана",timeout:"Превышен таймаут",denied:"Нет полномочий",busy:"Другая операция",invalid_request:"Недопустимый запрос",verification_refused:"Проверка отклонена",insufficient_staging_space:"Недостаточно места для проверки",verified_compatible:"Подпись и совместимость проверены"};
function renderOperations(data) {
  const operation = byId("operation-state");
  const verification = byId("verification-state");
  operation.replaceChildren();
  verification.replaceChildren();
  const op = data.operation?.record;
  if (data.operation?.availability === "available" && op) {
    pair(operation,"Обновление",op.previous+" → "+op.target);
    pair(operation,"Фаза",phases[op.phase] ?? "Неизвестная фаза");
  } else {
    pair(operation,"Обновление",data.operation?.availability === "absent" ? "Нет сохранённой незавершённой операции" : "Состояние недоступно");
  }
  const check = data.verification?.record;
  if (data.verification?.availability === "available" && check) {
    pair(verification,"Проверка выпуска",check.target);
    pair(verification,"Результат",verificationLabels[check.state] ?? "Неизвестное состояние");
    pair(verification,"Начало",formatTime(check.started_at));
    pair(verification,"Завершение",formatTime(check.finished_at));
  } else {
    pair(verification,"Проверка выпуска",data.verification?.availability === "absent" ? "Сохранённых проверок нет" : "Состояние недоступно");
  }
}
function render(data) {
  setText("version", data.installed_version ?? "Не определена");
  setText("consistency", data.runtime_consistent ? "Активный выпуск согласован" : "Не удалось подтвердить активный выпуск");
  setText("checked", formatTime(data.checked_at));
  const serviceList = byId("services");
  serviceList.replaceChildren();
  for (const [unit,label] of Object.entries(services)) pair(serviceList,label,states[data.services?.[unit]] ?? "Не определено");
  const diskList = byId("disk");
  diskList.replaceChildren();
  for (const [key,label] of [["application","Приложение"],["data","Данные"]]) {
    const disk = data.disk?.[key];
    pair(diskList,label,disk ? bytes(disk.available_bytes)+" свободно из "+bytes(disk.total_bytes) : "Не определено");
  }
  const stagingStates = {present:"Обнаружены неподтверждённые объекты; требуется проверка администратора",none:"Не обнаружены",unavailable:"Состояние недоступно"};
  pair(diskList, "Остатки подготовки обновлений", stagingStates[data.staging?.state] ?? "Состояние недоступно");
  const rows = byId("history");
  rows.replaceChildren();
  const history = data.history;
  setText("history-message", history?.state === "available" ? (history.entries?.length ? "" : "Записей нет") : history?.state === "absent" ? "История ещё не создана" : "История недоступна");
  for (const event of (history?.entries ?? [])) {
    const row = document.createElement("tr");
    for (const text of [formatTime(event.time),events[event.event] ?? "Неизвестно",event.previous+" → "+event.target]) {
      const cell = document.createElement("td");
      cell.textContent = text;
      row.append(cell);
    }
    rows.append(row);
  }
  renderOperations(data);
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
  clearRelease();
  setText("release-state","Проверяем GitHub…");
  try {
    const response = await fetch("/_otkrytie/updates/releases", {
      method:"POST",headers:{Authorization:"Bearer "+token},credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(35000)
    });
    if (epoch !== sessionEpoch) return;
    if (response.status === 403) {clear();message.textContent="Требуется действующая роль root. Войдите снова.";return;}
    if (!response.ok) throw new Error("Проверка релизов временно недоступна.");
    const data = await response.json();
    if (epoch !== sessionEpoch) return;
    if (data.schema !== 1) throw new Error("Неизвестный формат сведений о релизе.");
    const labels = {newer:"Найден более новый Preview",no_newer:"Более новых Preview не найдено",no_preview:"Опубликованных Preview нет",installed_unknown:"Установленная версия неизвестна",unavailable:"Не удалось проверить GitHub"};
    setText("release-state",labels[data.state] ?? "Не удалось проверить GitHub");
    setText("release-checked","Проверено: "+formatTime(data.checked_at));
    if (data.release) {
      setText("release-version",data.release.version);
      setText("release-notes",data.release.notes ?? "");
    }
    if (data.state === "newer" && data.release) {
      offered = data.release.version;
      byId("apply-release").hidden = false;
    }
    message.textContent = "Проверка сведений о релизах завершена.";
  } catch(error) {
    if (epoch !== sessionEpoch) return;
    if (token) setText("release-state","Проверка не выполнена.");
    throw error;
  }
}
async function applyRelease() {
  const target = offered;
  if (!target || !confirm("Установить версию " + target + "? Система будет недоступна несколько минут.")) return;
  const response = await fetch("/_otkrytie/updates/releases", {
    method:"POST",headers:{Authorization:"Bearer "+token,"X-Otkrytie-Apply":target},credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(35000)
  });
  const data = await response.json().catch(() => ({}));
  if (response.status !== 202) throw new Error(data.message || "Обновление не запустилось.");
  applying = {target, deadline: Date.now() + 1800000};
  byId("apply-release").hidden = true;
  message.textContent = "Обновление до " + target + " запущено. Не выключайте сервер.";
}
async function refresh({quiet=false}={}) {
  const epoch = sessionEpoch;
  const response = await fetch("/_otkrytie/updates/status", {
    method:"POST",headers:{Authorization:"Bearer "+token},credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(25000)
  });
  if (epoch !== sessionEpoch) return;
  if (applying && Date.now() < applying.deadline && !response.ok) throw new Error("Идёт обновление, панель временно недоступна.");
  if (response.status === 403) { clear(); throw new Error("Требуется действующая роль root. Войдите снова."); }
  if (!response.ok) throw new Error("Диагностика временно недоступна.");
  const data = await response.json();
  if (data.schema !== 1) throw new Error("Неизвестный формат диагностики.");
  if (epoch !== sessionEpoch) return;
  render(data);
  setText("poll-state","");
  if (!quiet) message.textContent = "Сведения обновлены.";
  if (applying && data.installed_version === applying.target && !data.operation?.record) {
    message.textContent = "Обновление до " + applying.target + " завершено. Обновите страницу.";
    applying = null;
  } else if (applying && data.history?.entries?.some(e => e.target === applying.target && ["rolled_back","rollback_failed"].includes(e.event))) {
    message.textContent = "Обновление не выполнено, смотрите историю и журнал сервера.";
    applying = null;
  }
}
function schedulePoll() {
  if (pollTimer !== null) clearTimeout(pollTimer);
  pollTimer = null;
  if (!token || !byId("auto-refresh").checked || document.hidden) return;
  pollTimer = setTimeout(async () => {
    pollTimer = null;
    if (!token || busy || document.hidden || !byId("auto-refresh").checked) {
      schedulePoll();
      return;
    }
    busy = true;
    const serial = ++runSerial;
    try { await refresh({quiet:true}); }
    catch (error) {
      if (serial !== runSerial) return;
      if (token) setText("poll-state","Автообновление недоступно; показаны предыдущие сведения.");
      else message.textContent = error.message || "Войдите снова.";
    }
    finally {if (serial === runSerial) {busy = false; schedulePoll();}}
  },15000);
}
async function run(task) {
  if (busy) return;
  busy = true;
  const serial = ++runSerial;
  for (const button of document.querySelectorAll("#login-panel button, #dashboard button")) if (button.id !== "logout") button.disabled = true;
  try { await task(); }
  catch (error) { if (serial === runSerial) message.textContent = error.message || "Запрос не выполнен."; }
  finally {
    if (serial !== runSerial) return;
    busy = false;
    form.elements.password.value = "";
    for (const button of document.querySelectorAll("#login-panel button, #dashboard button")) button.disabled = false;
    schedulePoll();
  }
}
form.addEventListener("submit", event => {
  event.preventDefault();
  run(async () => {
    message.textContent = "Проверяем полномочия…";
    const response = await fetch("/api/auth:signIn", {
      method:"POST",headers:{"Content-Type":"application/json","X-Authenticator":"basic"},
      body:JSON.stringify({account:form.elements.account.value,password:form.elements.password.value}),
      credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(12000)
    });
    form.elements.password.value = "";
    if (!response.ok) throw new Error("Вход не выполнен.");
    const {data} = await response.json();
    if (typeof data?.token !== "string" || !data.token) throw new Error("Сессия не получена.");
    token = data.token;
    try { await refresh(); } catch(error) { clear(); throw error; }
  });
});
byId("refresh").addEventListener("click", () => run(refresh));
byId("apply-release").addEventListener("click", () => run(applyRelease));
byId("auto-refresh").addEventListener("change", schedulePoll);
document.addEventListener("visibilitychange", schedulePoll);
byId("check-release").addEventListener("click", () => run(checkRelease));
byId("logout").addEventListener("click", () => {
  ++runSerial; busy = false; clear(); form.elements.password.value = "";
  for (const button of document.querySelectorAll("#login-panel button, #dashboard button")) button.disabled = false;
  message.textContent="Локальная сессия панели очищена.";
});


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
