// What Nautra's answer to one POST means.
// Nautra runs the probe once for each POST (`[invoke]` in nautra.toml). A run that ends with
// exit code 0 is answered 200 with what the probe printed; any other is answered 500 with
// {"error": "...", "exit_code": N}.

// The exit code Nautra gives a run it stopped at its deadline (`timeout` in nautra.toml).
const NAUTRA_EXIT_TIMEOUT = 124;

// "answer": the probe printed its line, which is `text`.
// "timeout": the run was stopped at its deadline, so the site did not reply in time.
// "failed": anything else. It says nothing about the site.
export function readReply(status, body) {
  if (status === 200) {
    const text = String(body).trim();
    return text ? { kind: "answer", text } : { kind: "failed" };
  }
  try {
    if (JSON.parse(body).exit_code === NAUTRA_EXIT_TIMEOUT) return { kind: "timeout" };
  } catch {
    // Not Nautra's sentence about a run: failed, below.
  }
  return { kind: "failed" };
}

export function isSettled(reply) {
  if (reply.kind !== "answer") return false;
  try {
    return JSON.parse(reply.text).status !== 502;
  } catch {
    return false;
  }
}

// What a request to the container that did not come back means: our own deadline passed, or
// the container did not take the request.
export function readFailure(error) {
  const name = error && error.name;
  return { kind: name === "TimeoutError" || name === "AbortError" ? "timeout" : "failed" };
}
