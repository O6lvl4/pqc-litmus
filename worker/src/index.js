// The pqc-litmus API.
// The Worker is the entrance; the connection to the site itself is left to a container.
// Inside the container, Nautra listens on a port and runs the wasm written in Almide (api/)
// once for each request it is sent (nautra.toml).
// A Worker's TCP sockets cannot connect to Cloudflare's own IP ranges, so checking a site
// behind Cloudflare needs the container.
// What DNS shows (dns.js) and the signing keys a site publishes (keys.js) are checked from
// here, without the container, and added to the same answer.
import { DurableObject } from "cloudflare:workers";
import { checkDns } from "./dns.js";
import { isIpAddress, normalizeHost, poolIndex } from "./host.js";
import { checkKeys } from "./keys.js";
import { askBoth } from "./hedge.js";
import { isSettled, readFailure, readReply } from "./probe.js";

// Where Nautra listens inside the container (`[invoke]` in nautra.toml). Each POST is one run
// of the probe: the body is the site's name, the response is what the probe printed. What the
// probe may do (outbound connections, memory, time) is in nautra.toml, not here.
const PROBE_PORT = 8080;
const PROBE_URL = "http://probe/";           // the name is not looked up: the port is the container's
const PROBE_TIMEOUT_MS = 28000;              // Nautra stops a run at 25 s (nautra.toml); this is past that
const READY_WITHIN_MS = 30000;               // how long a starting container is waited for
const READY_EVERY_MS = 250;                  // how long between two asks whether Nautra is up
const MAX_PARALLEL = 6;                      // checks one container runs at the same time
const INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000; // a container is stopped after 2 minutes unused
const POOL_SIZE = 2;                         // the most containers running at once
const CACHE_TTL_MS = 10 * 60 * 1000;         // how long one site's result is reused
const CACHE_MAX = 500;
const EXTRA_TIMEOUT_MS = 7000;               // how long DNS and the signing keys are waited for; past it they are "not checked"
const HEDGE_MS = 5000;
const OUTSIDE_TIMEOUT_MS = 28000;
const OUTSIDE_NAME = "cloud-run-tokyo";

async function askOutside(env, host) {
  try {
    const res = await fetch(new URL("/invocations", env.OUTSIDE_PROBE_URL), {
      method: "POST",
      body: host,
      headers: { authorization: `Bearer ${env.OUTSIDE_PROBE_TOKEN}` },
      signal: AbortSignal.timeout(OUTSIDE_TIMEOUT_MS),
    });
    const text = await res.text();
    return { ...readReply(res.status, text), detail: `${res.status} ${text.slice(0, 300)}` };
  } catch (error) {
    return { ...readFailure(error), detail: String(error) };
  }
}

// Resolves to null when the promise fails or is not done in time.
function within(promise, ms) {
  return Promise.race([
    promise.catch(() => null),
    new Promise((resolve) => setTimeout(() => resolve(null), ms)),
  ]);
}

function json(body, status, headers) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  });
}

function corsHeaders(request, env) {
  const origin = request.headers.get("origin");
  const allowed = String(env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (origin && (allowed.includes("*") || allowed.includes(origin))) {
    return { "access-control-allow-origin": origin, vary: "origin" };
  }
  return {};
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = corsHeaders(request, env);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: { ...cors, "access-control-allow-methods": "GET", "access-control-max-age": "86400" },
      });
    }
    // `error` is a sentence for a person; `code` is the word a program reads. The sentence
    // may be reworded or translated; the code does not change.
    if (request.method !== "GET") return json({ error: "Only GET is accepted", code: "method_not_allowed" }, 405, cors);

    if (url.pathname === "/") {
      return json({ name: "pqc-litmus", usage: "/check?host=example.com" }, 200, cors);
    }
    if (url.pathname !== "/check") return json({ error: "not found", code: "not_found" }, 404, cors);

    const host = normalizeHost(url.searchParams.get("host"));
    if (!host && isIpAddress(url.searchParams.get("host"))) {
      return json({ error: "Enter the site's name, not an IP address", code: "ip_address" }, 400, cors);
    }
    if (!host) {
      return json(
        { error: "Could not read the address. Enter it in a form such as www.example.com", code: "invalid_url" },
        400,
        cors,
      );
    }

    if (env.RATE_LIMITER) {
      const key = request.headers.get("cf-connecting-ip") || "unknown";
      const { success } = await env.RATE_LIMITER.limit({ key });
      if (!success) {
        return json(
          { error: "The request limit was reached. Wait about a minute and try again", code: "rate_limited" },
          429,
          { ...cors, "retry-after": "60" },
        );
      }
    }

    try {
      const stub = env.CHECKER.getByName(`pool-${poolIndex(host, POOL_SIZE)}`);
      const res = await stub.fetch(`http://checker/check?host=${encodeURIComponent(host)}`, {
        signal: AbortSignal.timeout(40000),
      });
      return new Response(res.body, {
        status: res.status,
        headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...cors },
      });
    } catch {
      return json(
        { error: "The checker is not ready yet. Wait a moment and try again", code: "not_ready" },
        503,
        cors,
      );
    }
  },
};

// The Durable Object that owns one container.
export class Checker extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.starting = undefined;
    this.running = 0;
    this.cache = new Map(); // host -> { at, status, body }
    const container = ctx.container;
    if (container?.running) {
      ctx.blockConcurrencyWhile(() => container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS));
    }
  }

  async fetch(request) {
    const container = this.ctx.container;
    if (!container) return json({ error: "The container is not configured", code: "check_failed" }, 500);

    const url = new URL(request.url);
    const host = url.searchParams.get("host") || "";
    const hit = this.cache.get(host);
    if (hit && Date.now() - hit.at < CACHE_TTL_MS) {
      return new Response(hit.body, { status: hit.status });
    }

    // DNS and the signing keys are checked while the container starts.
    const extras = Promise.all([
      within(checkDns(host), EXTRA_TIMEOUT_MS),
      within(checkKeys(host), EXTRA_TIMEOUT_MS),
    ]);

    const outside = this.env.OUTSIDE_PROBE_URL && this.env.OUTSIDE_PROBE_TOKEN;
    const reply = await askBoth({
      first: () => this.askContainer(host),
      second: outside ? () => askOutside(this.env, host) : null,
      hedgeMs: container.running ? HEDGE_MS : 0,
      settled: isSettled,
    });
    const from = reply.from === "second" ? OUTSIDE_NAME : "cloudflare";
    if (reply.kind !== "answer") {
      console.log(JSON.stringify({ host, from, kind: reply.kind, code: reply.code, detail: reply.detail }));
    }

    if (reply.code === "not_ready") {
      return json({ error: "The checker is not ready yet. Wait a moment and try again", code: "not_ready" }, 503);
    }
    if (reply.code === "busy") {
      return json({ error: "The checker is busy. Wait a moment and try again", code: "busy" }, 503);
    }
    // The probe did not run to its end for a reason that is not the site's: not remembered.
    const failed = () =>
      json({ error: "The check returned no result. Wait a moment and try again", code: "check_failed" }, 502);
    if (reply.kind === "failed") return failed();

    let status;
    let body;
    if (reply.kind === "timeout") {
      status = 504;
      body = JSON.stringify({
        error: "The check did not finish in time. The site did not reply, or it cannot be reached from outside",
        code: "timeout",
      });
    } else {
      let data;
      try {
        data = JSON.parse(reply.text);
      } catch {
        return failed();
      }
      status = Number.isInteger(data.status) ? data.status : 502;
      delete data.status;
      data.checked_from = from;
      if (status === 200) {
        // What could not be checked is null; the certificate's result is returned all the same.
        const [dns, signingKeys] = await extras;
        data.dns = dns;
        data.signing_keys = signingKeys;
      }
      body = JSON.stringify(data);
    }
    // A site that was not reached (502, 504) is remembered too, so that it is not tried over and over.
    if (status === 200 || status === 502 || status === 504) {
      if (this.cache.size >= CACHE_MAX) this.cache.delete(this.cache.keys().next().value);
      this.cache.set(host, { at: Date.now(), status, body });
    }
    return new Response(body, { status });
  }

  async askContainer(host) {
    try {
      this.starting ??= this.startAndWait().finally(() => {
        this.starting = undefined;
      });
      await this.starting;
    } catch (error) {
      return { kind: "failed", code: "not_ready", detail: String(error) };
    }

    // One container runs only so many checks at once; the rest are turned away, not queued.
    if (this.running >= MAX_PARALLEL) return { kind: "failed", code: "busy" };
    this.running++;
    try {
      // The Worker has already checked the shape of the site's name. It is the whole body of
      // the request and the whole of the probe's stdin: no command line and no shell reads it.
      // The probe cannot cut short a connection it is waiting on. A site that never answers
      // is stopped by Nautra at its deadline, which answers that it did so.
      const res = await this.ctx.container.getTcpPort(PROBE_PORT).fetch(PROBE_URL, {
        method: "POST",
        body: host,
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      const text = await res.text();
      return { ...readReply(res.status, text), detail: `${res.status} ${text.slice(0, 300)}` };
    } catch (error) {
      return { ...readFailure(error), detail: String(error) };
    } finally {
      this.running--;
    }
  }

  async startAndWait() {
    const container = this.ctx.container;
    if (!container.running) {
      // Without enableInternet the container cannot reach a site outside.
      // Holding outbound connections to port 443 of public addresses is Nautra's job inside it
      // (`net` in nautra.toml).
      container.start({
        image: container.images.base,
        instance: this.env.INSTANCE_TYPE || "basic",
        enableInternet: true,
      });
    }
    await container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
    // `running` means only that a start was asked for. Nautra answers GET /ping once it
    // listens, without running anything, so the port is asked until it does.
    const port = container.getTcpPort(PROBE_PORT);
    const until = Date.now() + READY_WITHIN_MS;
    while (Date.now() < until) {
      try {
        const res = await port.fetch(`${PROBE_URL}ping`, { signal: AbortSignal.timeout(2000) });
        await res.arrayBuffer();
        if (res.ok) return;
      } catch {
        // Not listening yet.
      }
      await new Promise((resolve) => setTimeout(resolve, READY_EVERY_MS));
    }
    throw new Error("Nautra did not start listening in the container");
  }
}
