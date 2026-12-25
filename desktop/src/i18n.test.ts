// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  applyLocale,
  LOCALE_STORAGE_KEY,
  readLocale,
  setLocale,
  stopLocalizing,
  translateText,
} from "./i18n";

describe("desktop localization", () => {
  beforeEach(() => {
    const values = new Map<string, string>();
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      value: {
        clear: () => values.clear(),
        getItem: (key: string) => values.get(key) ?? null,
        removeItem: (key: string) => values.delete(key),
        setItem: (key: string, value: string) => values.set(key, String(value)),
      },
    });
    document.body.innerHTML = "";
    delete document.documentElement.dataset.locale;
    document.documentElement.lang = "";
  });

  afterEach(() => {
    stopLocalizing();
  });

  it("translates exact labels and common interpolated counts", () => {
    expect(translateText("安全检查", "en-US")).toBe("Security");
    expect(translateText("ARIA 标签", "zh-CN")).toBe("ARIA 标签");
    expect(translateText("已保护 3 个 AI 应用", "en-US")).toBe("3 AI apps protected");
    expect(translateText("4 条消息", "en-US")).toBe("4 messages");
    expect(translateText("更新于 刚刚", "en-US")).toBe("Updated Just now");
    expect(translateText("一致副本", "en-US")).toBe("Identical copies");
    expect(translateText("调用 2", "en-US")).toBe("2 calls");
    expect(translateText("另有 3 个协议事件。", "en-US")).toBe("Plus 3 protocol events.");
  });

  it("translates dynamic security, activity, and pagination copy without mixed fragments", () => {
    expect(translateText("正在检查 Codex 的连接", "en-US")).toBe("Checking Codex connections");
    expect(translateText("Codex 的发送内容命中“访问凭据”规则", "en-US"))
      .toBe("Codex outgoing content matched the “Access credentials” rule");
    expect(translateText("位置：发送请求 · 对话文本", "en-US"))
      .toBe("Location: Request · Conversation text");
    expect(translateText("4 条时序消息", "en-US")).toBe("4 timeline messages");
    expect(translateText("个受保护应用 · 总开关", "en-US"))
      .toBe("protected apps · master switch ");
  });

  it("switches and persists the selected language", () => {
    expect(readLocale()).toBe("zh-CN");
    setLocale("en-US");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("en-US");
    expect(readLocale()).toBe("en-US");
    expect(document.documentElement.dataset.locale).toBe("en-US");
    expect(document.documentElement.lang).toBe("en-US");
    setLocale("zh-CN");
    expect(document.documentElement.lang).toBe("zh-CN");
  });

  it("updates rendered UI, observes new nodes, and leaves user content untouched", async () => {
    document.body.innerHTML = `
      <nav>安全检查</nav>
      <pre>安全连接已记录完整过程</pre>
      <div data-i18n-skip>我的 AI 应用</div>
    `;
    applyLocale("en-US");
    expect(document.querySelector("nav")?.textContent).toBe("Security");
    expect(document.querySelector("pre")?.textContent).toBe("安全连接已记录完整过程");
    expect(document.querySelector("[data-i18n-skip]")?.textContent).toBe("我的 AI 应用");

    const button = document.createElement("button");
    button.textContent = "刷新";
    document.body.append(button);
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(button.textContent).toBe("Refresh");

    button.textContent = "用户输入的原始内容";
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(button.textContent).toBe("用户输入的原始内容");

    button.textContent = "刷新";
    await new Promise(resolve => setTimeout(resolve, 0));
    applyLocale("zh-CN");
    expect(button.textContent).toBe("刷新");
  });

  it("restores dynamic Chinese time text after switching back from English", async () => {
    document.body.innerHTML = "<span>更新于 刚刚</span>";
    applyLocale("en-US");
    expect(document.querySelector("span")?.textContent).toBe("Updated Just now");

    // React always renders the canonical Chinese source, even while English
    // is active. The observer localizes this churn to English.
    document.querySelector("span")!.textContent = "更新于 16 秒前";
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(document.querySelector("span")?.textContent).toBe("Updated 16 sec ago");

    applyLocale("zh-CN");
    expect(document.querySelector("span")?.textContent).toBe("更新于 16 秒前");
  });

  it("does not restore old text when React updates app names or pagination", async () => {
    document.body.innerHTML = "<h2>Codex</h2><span>第 1 / 3 页</span>";
    applyLocale("zh-CN");

    document.querySelector("h2")!.textContent = "Claude Desktop";
    document.querySelector("span")!.textContent = "第 2 / 3 页";
    await new Promise(resolve => setTimeout(resolve, 0));

    expect(document.querySelector("h2")?.textContent).toBe("Claude Desktop");
    expect(document.querySelector("span")?.textContent).toBe("第 2 / 3 页");
  });
});
