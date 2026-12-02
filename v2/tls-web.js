"use strict";

const form = document.querySelector("#tls");
const status = document.querySelector("#result");

async function fileText(field, limit) {
  const file = field.files[0];
  if (!file) return "";
  if (file.size > limit) throw new Error("Файл превышает допустимый размер.");
  return file.text();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const fields = form.elements;
  const button = form.querySelector("button");
  button.disabled = true;
  status.textContent = "Проверяем полномочия и сертификат…";
  try {
    const response = await fetch("/api/auth:signIn", {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-Authenticator": "basic"},
      body: JSON.stringify({account: fields.account.value, password: fields.password.value}),
    });
    fields.password.value = "";
    if (!response.ok) throw new Error("Вход не выполнен. Проверьте логин и пароль.");
    const {data} = await response.json();
    if (!data?.token) throw new Error("Не получена сессия администратора.");
    const result = await fetch(location.pathname, {
      method: "POST",
      headers: {"Content-Type": "application/json", Authorization: "Bearer " + data.token},
      body: JSON.stringify({
        certificate: await fileText(fields.certificate, 256 * 1024),
        key: await fileText(fields.key, 64 * 1024),
        ca: await fileText(fields.ca, 256 * 1024),
        host: fields.host.value.trim(),
      }),
    });
    const reply = await result.json();
    status.textContent = reply.message;
    if (result.ok) form.reset();
  } catch (error) {
    status.textContent = error.message || "Не удалось заменить сертификат.";
  } finally {
    fields.password.value = "";
    button.disabled = false;
  }
});
