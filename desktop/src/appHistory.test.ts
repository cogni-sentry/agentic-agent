import { describe, expect, it } from "vitest";
import { groupAppHistorySessions } from "./appHistory";
import type { Session } from "./types";

function session(id: string, startedAt: string, conversation?: string): Session {
  return {
    id,
    started_at: startedAt,
    chat_session_id: conversation,
  } as Session;
}

describe("app history conversation grouping", () => {
  it("groups multiple turns from one provider conversation in chronological order", () => {
    const later = session("later", "2026-12-31T08:01:00Z", "conversation-1");
    const earlier = session("earlier", "2026-12-31T08:00:00Z", "conversation-1");
    const unrelated = session("other", "2026-12-31T08:02:00Z", "conversation-2");

    const groups = groupAppHistorySessions([later, earlier, unrelated]);

    expect(groups).toHaveLength(2);
    expect(groups[0].sessions.map(item => item.id)).toEqual(["earlier", "later"]);
    expect(groups[0].latest.id).toBe("later");
    expect(groups[1].sessions.map(item => item.id)).toEqual(["other"]);
  });

  it("does not merge records that have no provider conversation id", () => {
    const first = session("first", "2026-12-31T08:00:00Z");
    const second = session("second", "2026-12-31T08:01:00Z");

    expect(groupAppHistorySessions([first, second]).map(group => group.key))
      .toEqual(["session:first", "session:second"]);
  });
});
