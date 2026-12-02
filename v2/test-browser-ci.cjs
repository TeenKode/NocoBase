"use strict";

const assert = require("node:assert/strict");
const { chromium } = require("playwright-core");

async function main() {
  const [origin, chrome, pin] = process.argv.slice(2);
  const browser = await chromium.launch({
    executablePath: chrome,
    args: ["--ignore-certificate-errors-spki-list=" + pin, "--disable-background-networking"],
  });
  try {
    const context = await browser.newContext({serviceWorkers: "block"});
    const external = [];
    await context.route("**/*", (route) => {
      const target = new URL(route.request().url());
      if (target.origin === origin) return route.continue();
      external.push(target.origin);
      return route.abort();
    });
    const page = await context.newPage();
    const tlsPage = await page.goto(origin + "/_otkrytie/tls");
    assert.equal(tlsPage.status(), 200);
    await page.getByRole("heading", {name: "Сертификат HTTPS"}).waitFor();
    await page.getByRole("button", {name: "Заменить сертификат"}).waitFor();
    const homepage = await page.goto(origin + "/");
    assert.equal(homepage.status(), 200);
    await page.locator('input[type="password"]').first().waitFor({timeout: 30000});
    assert.deepEqual([...new Set(external)], []);
    console.log("Chromium renders NocoBase login and TLS form without external page requests");
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
