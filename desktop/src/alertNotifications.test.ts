import { describe, expect, it } from "vitest";
import {
  actionableAlertFindings,
  parseAlertNotificationIDs,
  planAlertDelivery,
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

  it("routes foreground alerts in-app and background alerts to the notice window", () => {
    const background = planAlertDelivery(findings, ["high-1"], false);
    expect(background.alerts.map(item => item.id)).toEqual(["medium-1"]);
    expect(background.notifiedIDs).toEqual(["high-1", "medium-1"]);
    expect(background.target).toBe("background_window");

    const duplicate = planAlertDelivery(findings, background.notifiedIDs, false);
    expect(duplicate.alerts).toEqual([]);
    expect(duplicate.notifiedIDs).toEqual(["high-1", "medium-1"]);
    expect(duplicate.target).toBe("none");

    const foreground = planAlertDelivery(findings, [], true);
    expect(foreground.target).toBe("in_app");
  });

  it("seeds the initial observation as a baseline without alarming on history", () => {
    const baseline = rememberAlertNotificationIDs([], actionableAlertFindings(findings));
    expect(unseenAlertFindings(findings, baseline)).toEqual([]);
  });
});
