"use strict";

// Загружаем файлы прямо из репозитория. Все запросы API перехватываются до выхода в сеть.
const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require("playwright");

async function scenario(browser, width) {
  const page = await browser.newPage({ viewport: { width, height: 844 } });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("dialog", dialog => dialog.accept());

  let mode = "direct";
  let deviceError = null;
  let enabled = true;
  let polling = false;
  const calls = [];
  const files = { "/": "index.html", "/style.css": "style.css", "/app.js": "app.js" };
  await page.route("**/*", async route => {
    const request = route.request();
    const { pathname, searchParams } = new URL(request.url());
    if (files[pathname]) {
      return route.fulfill({ path: path.resolve(__dirname, "../admin/static", files[pathname]) });
    }
    const reply = (json, status = 200) => route.fulfill({ json, status });
    if (pathname === "/api/session") return reply({ authenticated: polling, csrf: "token" });
    if (pathname === "/api/login") return reply({ authenticated: true, csrf: "token" });
    if (pathname === "/api/state") {
      if (mode === "error") return reply({ error: "Нет связи" }, 503);
      const number = Number(searchParams.get("devices_page"));
      const upstreamPage = Number(searchParams.get("upstreams_page"));
      return reply({
        endpoint: "vpn.example.org:51820", service_active: true,
        route_status: mode, active_name: mode === "vpn" ? "Основной" : null,
        devices_page: { number, pages: 2, total: 51 },
        upstreams_page: { number: upstreamPage, pages: 2, total: 51 },
        device_error: deviceError,
        devices: deviceError ? [] : [{ id: "key-" + number, name: "ПК " + number, address: "10.1.0.2" }],
        upstreams: [{ id: "wg1", name: "VPN " + upstreamPage, kind: "wireguard",
          replaceable: true, toggleable: true, enabled }],
      });
    }
    if (pathname === "/api/operations/toggle") {
      if (polling) return reply({ ok: true });
      polling = true;
      return reply({ operation: "toggle", elapsed: 28 }, 202);
    }
    calls.push([pathname, request.headers()["x-csrf-token"], request.postDataJSON()]);
    if (pathname === "/api/devices/revoke") return reply({ error: "Устройство изменилось" }, 409);
    if (pathname === "/api/devices") {
      mode = "error";
      return reply({ config: "[Interface]\n", filename: "test.conf" });
    }
    if (pathname === "/api/upstreams/toggle") {
      enabled = request.postDataJSON().enabled;
      return reply({ operation: "toggle" }, 202);
    }
    if (pathname === "/api/upstreams") return reply({ error: "Ошибка профиля" }, 400);
    return reply({ ok: true });
  });

  const text = (selector, value) => page.locator(selector).getByText(value, { exact: true }).waitFor();
  const status = value => page.waitForFunction(
    value => document.querySelector("#active-upstream").textContent === value, value);
  await page.goto("http://127.0.0.1:8787/");
  await page.fill("#username", "admin");
  await page.fill("#password", "test");
  await page.click("#login-form button");
  await status("Прямой выход без VPN");
  await page.click("#devices-next");
  await text("#device-rows", "ПК 2");
  await page.click("#device-rows button");
  await page.getByText("Устройство изменилось").waitFor();
  assert.deepEqual(calls.pop(), ["/api/devices/revoke", "token", { id: "key-2" }]);

  await page.click("#create-device");
  await page.fill("#device-name", "ПК");
  await page.click("#device-form button[type=submit]");
  await status("Данные устарели");
  assert.equal(await page.locator("#device-rows tr").count(), 0);
  assert.equal(await page.isDisabled("#create-device"), true);
  assert.equal(await page.isDisabled("#create-upstream"), true);
  const download = page.waitForEvent("download");
  await page.click("#download-link");
  assert.equal((await download).suggestedFilename(), "test.conf");

  deviceError = "Проверьте AllowedIPs";
  for (const [result, label] of [["none", "Нет клиентского маршрута"],
    ["unknown", "Маршрут неизвестен"], ["vpn", "Основной"]]) {
    mode = result;
    await page.click("#refresh");
    await status(label);
  }
  await page.getByText(deviceError).waitFor();
  assert.equal(await page.isDisabled("#create-device"), true);
  await page.click("#upstreams-tab");
  await page.click("#upstreams-next");
  await text("#upstream-rows", "VPN 2");
  await page.getByRole("button", { name: /Отключить/ }).click();
  await page.getByText(/Прошло 28 с/).waitFor();
  assert.equal(await page.isDisabled("#refresh"), true);
  await page.reload();
  await page.getByText("Изменение туннеля применено.").waitFor();
  await page.click("#upstreams-tab");
  await text("#upstream-rows", "Отключён");
  assert.deepEqual(calls.pop(), ["/api/upstreams/toggle", "token", { id: "wg1", enabled: false }]);
  await page.getByRole("button", { name: /Заменить/ }).click();
  await page.fill("#upstream-config", "неполный профиль");
  await page.click("#upstream-form button[type=submit]");
  await page.getByText("Ошибка профиля").waitFor();
  assert.equal(await page.inputValue("#upstream-config"), "неполный профиль");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.click("#logout");
  await page.locator("#login").waitFor();
  assert.equal(await page.getAttribute("#download-link", "href"), null);
  assert.equal(await page.inputValue("#upstream-config"), "");
  assert.deepEqual(errors, []);
  await page.close();
  console.log("OK, Chromium, ширина " + width);
}

(async () => {
  const browser = await chromium.launch();
  try {
    for (const width of [1280, 390]) await scenario(browser, width);
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
