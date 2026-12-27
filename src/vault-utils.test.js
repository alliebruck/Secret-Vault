import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { generateSecret, getRotationStatus, parseRotationDate } from "./vault-utils.js";

describe("vault utilities", () => {
  test("generates a secret with the requested length", () => {
    assert.equal(generateSecret(64).length, 64);
  });

  test("parses date-only rotation values in local time", () => {
    const date = parseRotationDate("2026-08-05");
    assert.equal(date.getFullYear(), 2026);
    assert.equal(date.getMonth(), 7);
    assert.equal(date.getDate(), 5);
  });

  test("classifies rotation dates relative to the supplied day", () => {
    const today = new Date(2026, 7, 5, 12);

    assert.deepEqual(getRotationStatus({ expires_at: null }, today), {
      key: "no-expiry",
      label: "no expiry",
      daysUntil: null
    });
    assert.deepEqual(getRotationStatus({ expires_at: "2026-08-04" }, today), {
      key: "overdue",
      label: "rotation due",
      daysUntil: -1
    });
    assert.deepEqual(getRotationStatus({ expires_at: "2026-08-05" }, today), {
      key: "due-soon",
      label: "due today",
      daysUntil: 0
    });
    assert.deepEqual(getRotationStatus({ expires_at: "2026-08-19" }, today), {
      key: "due-soon",
      label: "due in 14d",
      daysUntil: 14
    });
    assert.deepEqual(getRotationStatus({ expires_at: "2026-08-20" }, today), {
      key: "scheduled",
      label: "2026-08-20",
      daysUntil: 15
    });
  });
});
