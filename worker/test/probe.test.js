// Run with `node --test`.
// The bodies here are what Nautra 0.2.0 answers, copied from a local run.
import assert from "node:assert/strict";
import { test } from "node:test";
import { readFailure, readReply } from "../src/probe.js";

test("a run that ended is answered with what the probe printed", () => {
  const line = '{"status":200,"host":"example.com"}';
  assert.deepEqual(readReply(200, `${line}\n`), { kind: "answer", text: line });
});

test("a run Nautra stopped at its deadline is the site not replying in time", () => {
  const body = '{"error":"stopped: the run passed its 25000 ms deadline","exit_code":124}';
  assert.deepEqual(readReply(500, body), { kind: "timeout" });
});

test("any other end says nothing about the site", () => {
  assert.deepEqual(readReply(500, '{"error":"the run ended with 1","exit_code":1}'), { kind: "failed" });
  assert.deepEqual(readReply(500, "not json"), { kind: "failed" });
  assert.deepEqual(readReply(405, "requests are POSTed here\n"), { kind: "failed" });
  assert.deepEqual(readReply(200, "\n"), { kind: "failed" });
});

test("a request that did not come back is a timeout only when our own deadline passed", () => {
  assert.deepEqual(readFailure(new DOMException("timed out", "TimeoutError")), { kind: "timeout" });
  assert.deepEqual(readFailure(new DOMException("aborted", "AbortError")), { kind: "timeout" });
  assert.deepEqual(readFailure(new Error("the container is not listening")), { kind: "failed" });
  assert.deepEqual(readFailure(undefined), { kind: "failed" });
});
