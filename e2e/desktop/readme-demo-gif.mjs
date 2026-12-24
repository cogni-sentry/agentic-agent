import { spawn } from "node:child_process";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "@playwright/test";
import gifenc from "gifenc";
import { PNG } from "pngjs";

const { GIFEncoder, applyPalette, quantize } = gifenc;

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const outputRoot = path.join(root, "docs", "assets");
const locales = [
  { code: "zh-CN", output: "agenticguard-demo-zh.gif" },
  { code: "en-US", output: "agenticguard-demo-en.gif" },
];

async function waitFor(url) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      // Servers are still starting.
    }
    await new Promise(resolve => setTimeout(resolve, 150));
  }
  throw new Error(`timed out waiting for ${url}`);
}

function blend(left, right, amount) {
  const result = Buffer.alloc(left.length);
  for (let index = 0; index < left.length; index += 1) {
    result[index] = Math.round(left[index] * (1 - amount) + right[index] * amount);
  }
  return result;
}

async function encodeGif(frames, target) {
  const gif = GIFEncoder();
  for (const frame of frames) {
    const palette = quantize(frame.data, 128, { format: "rgb565" });
    const indexed = applyPalette(frame.data, palette, "rgb565");
    gif.writeFrame(indexed, frame.width, frame.height, {
      palette,
      delay: frame.delay,
      repeat: 0,
    });
  }
  gif.finish();
  await writeFile(target, gif.bytes());
}

async function captureLocale(browser, locale) {
  await fetch("http://127.0.0.1:18091/__test/reset", { method: "POST" });
  const context = await browser.newContext({
    viewport: { width: 1024, height: 640 },
    colorScheme: "light",
    deviceScaleFactor: 1,
    locale: locale.code,
  });
  const page = await context.newPage();
  await page.addInitScript(value => {
    window.__AGENTICGUARD_UI_TOKEN__ = "e2e-local-token";
    localStorage.setItem("agenticguard-locale", value);
    localStorage.setItem("agenticguard-theme", "light");
  }, locale.code);
  await page.goto("http://127.0.0.1:1420/");
  await page.locator("main").waitFor();
  await page.locator(".boot-state").waitFor({ state: "detached" }).catch(() => {});
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(350);

  const screens = [];
  const capture = async (scrollTop = 0) => {
    await page.locator(".content").evaluate((element, top) => element.scrollTo(0, top), scrollTop);
    await page.waitForTimeout(260);
    screens.push(PNG.sync.read(await page.screenshot({ type: "png", animations: "disabled" })));
  };

  await capture();

  await page.getByTestId("nav-apps").click();
  await page.getByTestId("page-apps").waitFor();
  await capture();

  await page.getByTestId("app-detail-tab-history").click();
  await page.locator("#app-detail-panel-history").waitFor();
  await capture();

  await page.getByTestId("nav-security").click();
  await page.getByTestId("page-security").waitFor();
  await capture();
  await capture(280);

  await page.getByTestId("nav-activity").click();
  await page.getByTestId("page-activity").waitFor();
  await capture();

  const firstActivity = page.getByTestId("activity-row").first();
  await firstActivity.getByRole("button").first().click();
  await page.waitForTimeout(220);
  await capture(210);

  await page.getByTestId("nav-advanced").click();
  await page.getByTestId("page-policy").waitFor();
  await capture();
  await context.close();

  const frames = [];
  const push = (data, width, height, delay) => frames.push({ data, width, height, delay });
  push(screens[0].data, screens[0].width, screens[0].height, 950);
  for (let index = 1; index < screens.length; index += 1) {
    for (const amount of [0.34, 0.67]) {
      push(
        blend(screens[index - 1].data, screens[index].data, amount),
        screens[index].width,
        screens[index].height,
        90,
      );
    }
    push(screens[index].data, screens[index].width, screens[index].height, 900);
  }
  for (const amount of [0.34, 0.67]) {
    push(
      blend(screens.at(-1).data, screens[0].data, amount),
      screens[0].width,
      screens[0].height,
      90,
    );
  }

  const target = path.join(outputRoot, locale.output);
  await encodeGif(frames, target);
  console.log(`${locale.code}: ${target}`);
}

await mkdir(outputRoot, { recursive: true });
const processes = [
  spawn(process.execPath, [path.join(root, "e2e", "desktop", "mock-guard.mjs")], {
    cwd: root,
    stdio: "ignore",
  }),
  spawn(process.execPath, [path.join(root, "e2e", "desktop", "start-dev.mjs")], {
    cwd: root,
    stdio: "ignore",
  }),
];

try {
  await Promise.all([
    waitFor("http://127.0.0.1:18091/api/snapshot"),
    waitFor("http://127.0.0.1:1420/"),
  ]);
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    for (const locale of locales) await captureLocale(browser, locale);
  } finally {
    await browser.close();
  }
} finally {
  for (const child of processes) child.kill("SIGTERM");
}
