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
    expect(translateText("发现 3 个智能体", "en-US")).toBe("3 agents discovered");
    expect(translateText(
      "2026-12-31 02:00:00 · AI 网络会话 6 条 · 240.6 KiB",
      "en-US",
    )).toBe("2026-12-31 02:00:00 · 6 AI network sessions · 240.6 KiB");
    expect(translateText("13 个域名 · 22 个网络", "en-US")).toBe("13 domains · 22 networks");
    expect(translateText("5 个网络待决策", "en-US")).toBe("5 networks awaiting a decision");
    expect(translateText("在 Google Chrome 中确认使用了 DeepSeek", "en-US"))
      .toBe("Confirmed DeepSeek use in Google Chrome");
    expect(translateText("已关闭", "en-US")).toBe("Closed");
    expect(translateText("正在使用 · 3 个网站", "en-US")).toBe("In use · 3 sites");
    expect(translateText("正在使用 · 会话在详情中查看", "en-US"))
      .toBe("In use · View sessions in details");
    expect(translateText("等 4 个连接目标", "en-US")).toBe("and 4 more connection targets");
    expect(translateText("未记录", "en-US")).toBe("Not recorded");
    expect(translateText("未启用定时检查", "en-US")).toBe("Scheduled checks are not enabled");
  });

  it("translates dynamic security, activity, and pagination copy without mixed fragments", () => {
    expect(translateText("正在检查 Codex 的连接", "en-US")).toBe("Checking Codex connections");
    expect(translateText("Codex 的发送内容命中“访问凭据”规则", "en-US"))
      .toBe("Codex outgoing content matched the “Access credentials” rule");
    expect(translateText("Codex 的一段发送内容使用了旧规则，需要重新检查", "en-US"))
      .toBe("An outgoing message from Codex used an older rule bundle and needs a new check");
    expect(translateText(
      "这段历史内容由旧规则包检查，不能继续作为当前完整检查或当前告警。",
      "en-US",
    )).toBe(
      "This historical content was checked by an older rule bundle and cannot remain a current completed check or current alert.",
    );
    expect(translateText("位置：发送请求 · 对话文本", "en-US"))
      .toBe("Location: Request · Conversation text");
    expect(translateText("4 条时序消息", "en-US")).toBe("4 timeline messages");
    expect(translateText("个受保护应用 · 总开关", "en-US"))
      .toBe("protected apps · master switch ");
  });

  it("translates empty, onboarding, and diagnostics states without mixed Chinese", () => {
    const messages = [
      "检查未开启",
      "检查范围",
      "从未",
      "未启用",
      "共 61 个 Skill",
      "独立 Skill 清点",
      "还有 61 个 AI 插件等待首次检查",
      "安全检查发现 6 条需要确认的线索",
      "Doubao的本机会话已纳入本地安全检查",
      "DeepSeek Harness（deepseek-harness 进程）",
      "插件 · 来自 Codex · 1 个技能 · 1 项待检查",
      "chatgpt-desktop outgoing content matched the “索取隐藏指令” rule",
      " · 属于 Codex",
      " · 来自 Codex · 1 个技能 · 1 项待检查",
      "ChatGPT Desktop、DeepSeek Harness、WorkBuddy、豆包",
      "0  请求 ·  Observed",
      "1  个 AI 域名",
      " · 1 个技能",
      " · 1 项待检查",
      "请求 ·",
      "AI 自动检查暂时没开启",
      "继续正常使用 AI 应用。检测到活动后会显示在这里。",
      "目前没有需要你处理的安全线索",
      "完整清点尚未完成，当前显示 0 不代表本机没有 AI 应用。清点结束后结果会自动更新。",
      "流量接管已安全回退为直连，其他应用目前不会经过 Guard；本机代理仍可用，但请勿把当前状态当作完整保护。",
      "尚未发现正在使用的 AI",
      "本机网络层接管未启用；当前仅使用显式代理路径。",
      "Skill 扫描引擎",
      "立即扫描",
      "手动扫描",
      "当前为手动模式。保存地址或发现新 Skill 都不会自动上传，只有点击“立即扫描”才会开始。",
      "扫描引擎正在限速，这不是扫描异常",
      "由管理平台统一扫描",
      "风险告警",
      "这些插件已经找到，但还没有手动触发扫描，所以暂时不能判断是否安全。",
      "Skill 扫描默认不会自动运行。请在“检查与修复”配置扫描引擎后点击“立即扫描”。",
      "0 ms后",
      "预算 ≤ 10%，Guard 进程平均值",
      "Guard 已发现这些扩展，但首次检查尚未完成。 在检查完成前，不能把尚未检查视为已经确认安全。",
      "AI 外链管控",
      "每条决策都绑定当前智能体与该目标；放行一个网络不会放行其它网络，阻断一个网络也不会改变其它智能体。",
      "仅当前网络 · 本机持久化",
      "本机守护中",
      "已完成检查",
      "有 17 个 AI 插件没有完成检查",
      "待手动扫描：17 个",
      "还有 17 个 AI 扩展等待手动扫描",
      "没有发现相关插件或技能",
      "这不表示应用没有其他能力，只是当前本机清点没有找到对应内容。",
      "Guard 已在本机完成 AI 消息识别和本地规则检查，然后直接访问目标服务；当前管理平台不可达，平台侧综合判断暂不可用。管理平台不可达不代表没有进行识别，也不等于已经发生风险。",
      "已检查 22 条现有连接，其中 22 条需要重新连接；macOS 不允许强制中断其中 22 条，关闭并重新打开对应应用后新连接会接受检查",
      "尚未配置管理平台连接；当前以独立模式运行，本地保护不受影响。",
      "17 项等待手动扫描",
      "应用标识 · com.openai.codex",
      "独立保护运行中",
      "未连接管理平台；本机继续接管业务 TCP、识别 AI 与非 AI 会话，不能取得明文的协议立即从本机回源。",
      "终端 MITM 根证书已受系统信任，流量可通过本地 MITM 正常检查。",
    ];
    for (const message of messages) {
      expect(translateText(message, "en-US"), message).not.toMatch(/[\u3400-\u9fff]/);
    }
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
      <strong data-i18n-skip>安全检查</strong>
    `;
    applyLocale("en-US");
    expect(document.querySelector("nav")?.textContent).toBe("Security");
    expect(document.querySelector("pre")?.textContent).toBe("安全连接已记录完整过程");
    expect(document.querySelector("[data-i18n-skip]")?.textContent).toBe("我的 AI 应用");
    expect(document.querySelector("strong")?.textContent).toBe("安全检查");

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
