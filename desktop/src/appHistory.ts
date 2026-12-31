import type { Session } from "./types";

export type AppHistoryGroup = {
  key: string;
  sessions: Session[];
  latest: Session;
};

// The same provider conversation can span several HTTP connections. Keep the
// app-facing history as one conversation with ordered turns while retaining the
// original session records for detail links and tests.
export function groupAppHistorySessions(items: Session[]): AppHistoryGroup[] {
  const groups = new Map<string, Session[]>();
  for (const session of items) {
    const conversation = session.chat_session_id?.trim();
    const key = conversation ? `conversation:${conversation}` : `session:${session.id}`;
    const current = groups.get(key);
    if (current) current.push(session);
    else groups.set(key, [session]);
  }
  return Array.from(groups, ([key, sessions]) => {
    const ordered = [...sessions].sort((left, right) =>
      Date.parse(left.started_at || "") - Date.parse(right.started_at || ""));
    return {
      key,
      sessions: ordered,
      latest: ordered[ordered.length - 1],
    };
  });
}
