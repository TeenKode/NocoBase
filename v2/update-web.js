"use strict";
const byId = id => document.getElementById(id);
const form = byId("login");
const message = byId("message");
const dashboard = byId("dashboard");
let token = null;
let busy = false;
const services = {"otkrytie.service":"NocoBase","otkrytie-gateway.service":"HTTPS-шлюз","postgresql.service":"PostgreSQL"};
const states = {active:"Работает",inactive:"Остановлена",failed:"Ошибка",activating:"Запускается",deactivating:"Останавливается",reloading:"Перезапускается",maintenance:"Обслуживание",refreshing:"Обновляется"};
const events = {started:"Начато",updated:"Обновлено",rolled_back:"Выполнен откат",rollback_failed:"Ошибка отката"};
function setText(id, value) { byId(id).textContent = value; }
function formatTime(value) {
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
  dashboard.hidden = true;
  byId("login-panel").hidden = false;
  token = null;
  for (const id of ["version","consistency","checked","history-message"]) setText(id,"—");
  for (const id of ["services","disk","history"]) byId(id).replaceChildren();
  clearRelease();
  form.reset();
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
  byId("login-panel").hidden = true;
  dashboard.hidden = false;
}
function clearRelease() {
  setText("release-state","Проверка не выполнялась.");
  for (const id of ["release-version","release-checked","release-notes"]) setText(id,"");
}
async function checkRelease() {
  clearRelease();
  setText("release-state","Проверяем GitHub…");
  try {
    const response = await fetch("/_otkrytie/updates/releases", {
      method:"POST",headers:{Authorization:"Bearer "+token},credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(35000)
    });
    if (response.status === 403) {clear();throw new Error("Требуется действующая роль root. Войдите снова.");}
    if (!response.ok) throw new Error("Проверка релизов временно недоступна.");
    const data = await response.json();
    if (data.schema !== 1) throw new Error("Неизвестный формат сведений о релизе.");
    const labels = {newer:"Найден более новый Preview",no_newer:"Более новых Preview не найдено",no_preview:"Опубликованных Preview нет",installed_unknown:"Установленная версия неизвестна",unavailable:"Не удалось проверить GitHub"};
    setText("release-state",labels[data.state] ?? "Не удалось проверить GitHub");
    setText("release-checked","Проверено: "+formatTime(data.checked_at));
    if (data.release) {
      setText("release-version",data.release.version);
      setText("release-notes",data.release.notes ?? "");
    }
    message.textContent = "Проверка сведений о релизах завершена.";
  } catch(error) {
    if (token) setText("release-state","Проверка не выполнена.");
    throw error;
  }
}
async function refresh() {
  const response = await fetch("/_otkrytie/updates/status", {
    method:"POST",headers:{Authorization:"Bearer "+token},credentials:"omit",cache:"no-store",redirect:"error",signal:AbortSignal.timeout(25000)
  });
  if (response.status === 403) { clear(); throw new Error("Требуется действующая роль root. Войдите снова."); }
  if (!response.ok) throw new Error("Диагностика временно недоступна.");
  const data = await response.json();
  if (data.schema !== 1) throw new Error("Неизвестный формат диагностики.");
  render(data);
  message.textContent = "Сведения обновлены.";
}
async function run(task) {
  if (busy) return;
  busy = true;
  for (const button of document.querySelectorAll("button")) button.disabled = true;
  try { await task(); }
  catch (error) { message.textContent = error.message || "Запрос не выполнен."; }
  finally {
    busy = false;
    form.elements.password.value = "";
    for (const button of document.querySelectorAll("button")) button.disabled = false;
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
byId("check-release").addEventListener("click", () => run(checkRelease));
byId("logout").addEventListener("click", () => {clear();message.textContent="Локальная сессия панели очищена.";});
