import { describe, expect, it } from "vitest";
import {
  applyAlertDispositions,
  setAlertDisposition,
} from "./alertDispositions";
import type { Snapshot } from "./types";

const snapshot = {
  generated_at: "2026-12-25T00:00:00Z",
} as Snapshot;
const finding = {
  id: "platform:current-occurrence",
  suppressionKey: "platform:stable-issue",
};

describe("alert dispositions", () => {
  it("deletes only the current alert occurrence", () => {
    const dispositions = setAlertDisposition({}, finding, "deleted");
    const visible = applyAlertDispositions(snapshot, dispositions);

    expect(visible.suppressed_security_finding_ids).toEqual([finding.id]);
    expect(visible.suppressed_security_finding_keys).toEqual([]);
  });

  it("persists a false-positive decision by the stable issue key", () => {
    const dispositions = setAlertDisposition({}, finding, "false_positive");
    const visible = applyAlertDispositions(snapshot, dispositions);

    expect(visible.suppressed_security_finding_ids).toEqual([]);
    expect(visible.suppressed_security_finding_keys).toEqual([finding.suppressionKey]);
  });

  it("replaces a previous decision for the same alert", () => {
    const first = setAlertDisposition({}, finding, "deleted");
    const next = setAlertDisposition(first, finding, "false_positive");

    expect(Object.values(next)).toHaveLength(1);
    expect(Object.values(next)[0].status).toBe("false_positive");
  });
});
