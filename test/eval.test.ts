import assert from "node:assert/strict";
import test from "node:test";
import { belowThreshold, parseEvalArgs } from "../src/eval.js";

test("eval: argument parsing takes a path and threshold flags", () => {
  assert.deepEqual(parseEvalArgs([]), { path: "examples/eval/labeled.json", minVerdict: 0, minSeverity: 0 });
  assert.deepEqual(parseEvalArgs(["my.json", "--min-verdict", "85", "--min-severity", "90"]), {
    path: "my.json",
    minVerdict: 85,
    minSeverity: 90,
  });
  assert.throws(() => parseEvalArgs(["--min-verdict", "abc"]), /percentage/);
  assert.throws(() => parseEvalArgs(["--min-verdict", "101"]), /percentage/);
  assert.throws(() => parseEvalArgs(["--wat"]), /unknown eval flag/);
});

test("eval: threshold checks describe each violation", () => {
  const stats = { n: 10, verdicts: 9, nearSeverities: 8 };
  assert.deepEqual(belowThreshold(stats, { minVerdict: 0, minSeverity: 0 }), []);
  assert.deepEqual(belowThreshold(stats, { minVerdict: 85, minSeverity: 90 }), ["severity within ±1 80.0% < 90%"]);
  assert.deepEqual(belowThreshold({ n: 10, verdicts: 4, nearSeverities: 8 }, { minVerdict: 85, minSeverity: 80 }), [
    "verdict agreement 40.0% < 85%",
  ]);
  assert.deepEqual(belowThreshold({ n: 0, verdicts: 0, nearSeverities: 0 }, { minVerdict: 85, minSeverity: 90 }), ["no labeled items"]);
});
