const RANK = { answer: 2, timeout: 1, failed: 0 };

function better(a, b) {
  return (RANK[b.kind] ?? 0) >= (RANK[a.kind] ?? 0) ? b : a;
}

export function askBoth({ first, second, hedgeMs, settled }) {
  if (!second) return first().then((reply) => ({ ...reply, from: "first" }));
  return new Promise((resolve) => {
    let done = false;
    let secondStarted = false;
    let pending = 0;
    let best = null;
    let timer;

    const finish = (reply) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(reply);
    };

    const take = (reply) => {
      if (done) return;
      pending--;
      if (settled(reply)) return finish(reply);
      best = best ? better(best, reply) : reply;
      if (!secondStarted) return startSecond();
      if (pending === 0) finish(best);
    };

    const run = (ask, from) => {
      pending++;
      Promise.resolve()
        .then(ask)
        .then(
          (reply) => take({ ...reply, from }),
          () => take({ kind: "failed", from }),
        );
    };

    const startSecond = () => {
      if (secondStarted || done) return;
      secondStarted = true;
      clearTimeout(timer);
      run(second, "second");
    };

    run(first, "first");
    timer = setTimeout(startSecond, hedgeMs);
  });
}
