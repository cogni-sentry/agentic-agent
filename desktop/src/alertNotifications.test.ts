import { describe, expect, it } from "vitest";
import {
  actionableAlertFindings,
  parseAlertNotificationIDs,
  rememberAlertNotificationIDs,
  unseenAlertFindings,
} from "./alertNotifications";
import type { SecurityFinding, SecurityLevel } from "./securityCenter";

function finding(id: string, level: SecurityLevel): SecurityFinding {
  return {
    id,
    suppressionKey: `key:${id}`,
    source: "regex",
    level,
    title: id,
    subject: "subject",
    summary: "summary",
    impact: "impact",
    recommendation: "recommendation",
    evidence: [],
  };
}

describe("alert notifications", () => {
  const findings = [
    finding("high-1", "high"),
    finding("medium-1", "medium"),
    finding("attention-1", "attention"),
    finding("low-1", "low"),
  ];

  it("only treats high-risk and needs-review findings as popup alerts", () => {
    expect(actionableAlertFindings(findings).map(item => item.id)).toEqual([
      "high-1",
      "medium-1",
    ]);
  });

  it("suppresses alerts already shown in an earlier snapshot", () => {
    expect(
      unseenAlertFindings(findings, ["high-1"]).map(item => item.id),
    ).toEqual(["medium-1"]);
  });

  it("keeps a bounded, unique notification ledger", () => {
    expect(parseAlertNotificationIDs(
      JSON.stringify(["one", "one", 4, "", "two"]),
    )).toEqual(["one", "two"]);
    expect(parseAlertNotificationIDs("not-json")).toEqual([]);
    expect(
      rememberAlertNotificationIDs(["high-1"], [finding("high-1", "high"), finding("medium-1", "medium")]),
    ).toEqual(["high-1", "medium-1"]);
  });
});
