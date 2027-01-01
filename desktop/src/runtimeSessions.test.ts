import { describe, expect, it } from "vitest";
import {
  aggregateAISessions,
  groupSessionConversations,
  preferredSessionConversationKey,
} from "./pages/RuntimePage";
import type { Session } from "./types";

function session(id: string, chatSessionID?: string): Session {
  return {
    id,
    mode: "local_mitm",
    route: "local_ai_gateway",
    protocol: "https",
    state: "closed",
    source: "127.0.0.1:50000",
    destination: "api.deepseek.com:443",
    process: { pid: 1, name: "codex", app_id: "com.openai.codex" },
    method: "POST",
    host: "api.deepseek.com",
    path: "/responses",
    request_bytes: 100,
    response_bytes: 200,
    traffic_class: "ai",
    chat_session_id: chatSessionID,
    latency_ms: 10,
    started_at: "2026-12-18T08:00:00Z",
    updated_at: "2026-12-18T08:00:01Z",
    duration_ms: 1000,
  };
}

describe("runtime AI session grouping", () => {
  it("keeps one agent row even when its chat sessions have no explicit conversation ID", () => {
    const groups = aggregateAISessions([session("one"), session("two")]);
    expect(groups).toHaveLength(1);
    expect(groups[0].count).toBe(2);
  });

  it("groups different conversation IDs at the agent level", () => {
    const groups = aggregateAISessions([
      { ...session("unknown-first", "conversation-a"), process: {} },
      session("one", "conversation-a"),
      session("two", "conversation-a"),
      session("three", "conversation-b"),
      { ...session("independent"), process: {} },
    ]);
    expect(groups.map(group => group.count).sort()).toEqual([2, 3]);
  });

  it("keeps conversations separate inside one agent and orders turns oldest first", () => {
    const conversations = groupSessionConversations([
      { ...session("newer-a", "conversation-a"), started_at: "2026-12-18T08:02:00Z" },
      { ...session("only-b", "conversation-b"), started_at: "2026-12-18T08:01:00Z" },
      { ...session("older-a", "conversation-a"), started_at: "2026-12-18T08:00:00Z" },
    ]);
    expect(conversations).toHaveLength(2);
    const conversationA = conversations.find(item => item.key === "conversation:conversation-a");
    expect(conversationA?.connections.map(item => item.id)).toEqual(["older-a", "newer-a"]);
  });

  it("opens the conversation that owns the selected agent row before cached history settles", () => {
    const opened = { ...session("opened-turn", "conversation-current"), started_at: "2026-12-18T08:00:00Z" };
    const conversations = groupSessionConversations([
      { ...session("cached-older", "conversation-old"), started_at: "2026-12-18T08:00:00Z" },
      opened,
    ]);

    expect(preferredSessionConversationKey(opened, conversations))
      .toBe("conversation:conversation-current");
  });

  it("uses the verified provider instead of the shared browser executable as agent identity", () => {
    const groups = aggregateAISessions([
      {
        ...session("qwen-a", "qwen-conversation-a"),
        process: { name: "Safari", executable: "/Applications/Safari.app/Contents/MacOS/Safari" },
        host: "chat2.qianwen.com",
      },
      {
        ...session("qwen-b", "qwen-conversation-b"),
        process: { name: "Safari", executable: "/Applications/Safari.app/Contents/MacOS/Safari" },
        host: "chat2.qianwen.com",
      },
      {
        ...session("deepseek"),
        process: { name: "Safari", executable: "/Applications/Safari.app/Contents/MacOS/Safari" },
        host: "chat.deepseek.com",
      },
    ]);
    expect(groups).toHaveLength(2);
    expect(groups.find(group => group.primary.host === "chat2.qianwen.com")?.count).toBe(2);
  });

  it("keeps Chrome helper traffic in the Chrome browser application row", () => {
    const groups = aggregateAISessions([
      {
        ...session("chrome-main"),
        process: { name: "Google Chrome", app_id: "com.google.Chrome" },
      },
      {
        ...session("chrome-helper"),
        process: { name: "Google Chrome Helper (Renderer)", app_id: "com.google.Chrome.helper" },
      },
    ]);
    expect(groups).toHaveLength(1);
    expect(groups[0].key).toBe("ai|app:com.google.chrome");
    expect(groups[0].count).toBe(2);
  });
});
