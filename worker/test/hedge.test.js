import assert from "node:assert/strict";
import { test } from "node:test";
import { askBoth } from "../src/hedge.js";
import { isSettled } from "../src/probe.js";

const answer = (status) => ({ kind: "answer", text: JSON.stringify({ status }) });
const after = (ms, value) => () => new Promise((resolve) => setTimeout(() => resolve(value), ms));
const never = () => new Promise(() => {});

test("a reply is settled when the probe judged the site or refused the name", () => {
  assert.equal(isSettled(answer(200)), true);
  assert.equal(isSettled(answer(400)), true);
  assert.equal(isSettled(answer(502)), false);
  assert.equal(isSettled({ kind: "answer", text: "not json" }), false);
  assert.equal(isSettled({ kind: "timeout" }), false);
  assert.equal(isSettled({ kind: "failed" }), false);
});

test("without a second place the first reply is the answer", async () => {
  const reply = await askBoth({ first: after(1, { kind: "timeout" }), second: null, hedgeMs: 5, settled: isSettled });
  assert.deepEqual(reply, { kind: "timeout", from: "first" });
});

test("a settled first reply in time never asks the second place", async () => {
  let asked = false;
  const reply = await askBoth({
    first: after(1, answer(200)),
    second: () => {
      asked = true;
      return Promise.resolve(answer(200));
    },
    hedgeMs: 50,
    settled: isSettled,
  });
  assert.equal(reply.from, "first");
  assert.equal(asked, false);
});

test("a first place that does not answer in time is raced by the second", async () => {
  const reply = await askBoth({ first: never, second: after(1, answer(200)), hedgeMs: 5, settled: isSettled });
  assert.equal(reply.from, "second");
  assert.equal(reply.kind, "answer");
});

test("a first reply that did not reach the site asks the second at once", async () => {
  const started = Date.now();
  const reply = await askBoth({ first: after(1, answer(502)), second: after(1, answer(200)), hedgeMs: 10000, settled: isSettled });
  assert.equal(reply.from, "second");
  assert.ok(Date.now() - started < 1000);
});

test("when neither settles the more telling reply is kept", async () => {
  const reply = await askBoth({
    first: after(1, { kind: "failed", code: "busy" }),
    second: after(1, { kind: "timeout" }),
    hedgeMs: 10000,
    settled: isSettled,
  });
  assert.deepEqual(reply, { kind: "timeout", from: "second" });

  const unreached = await askBoth({ first: after(1, answer(502)), second: after(1, { kind: "failed" }), hedgeMs: 10000, settled: isSettled });
  assert.equal(unreached.from, "first");
  assert.equal(unreached.kind, "answer");
});

test("a second place that throws counts as failed", async () => {
  const reply = await askBoth({
    first: after(1, { kind: "timeout" }),
    second: () => Promise.reject(new Error("down")),
    hedgeMs: 10000,
    settled: isSettled,
  });
  assert.equal(reply.kind, "timeout");
  assert.equal(reply.from, "first");
});

test("with no wait the second place is asked at once, and the first is still run", async () => {
  let firstRan = false;
  const started = Date.now();
  const reply = await askBoth({
    first: () => {
      firstRan = true;
      return new Promise(() => {});
    },
    second: after(1, answer(200)),
    hedgeMs: 0,
    settled: isSettled,
  });
  assert.equal(reply.from, "second");
  assert.equal(firstRan, true);
  assert.ok(Date.now() - started < 1000);
});
