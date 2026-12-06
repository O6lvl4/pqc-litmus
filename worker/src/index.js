// The pqc-litmus API.
// The Worker is the entrance; the connection to the site itself is left to a container.
// Inside the container, Nautra runs the wasm written in Almide (api/) once for each check.
// A Worker's TCP sockets cannot connect to Cloudflare's own IP ranges, so checking a site
// behind Cloudflare needs the container.
// What DNS shows (dns.js) and the signing keys a site publishes (keys.js) are checked from
// here, without the container, and added to the same answer.
import { DurableObject } from "cloudflare:workers";
import { checkDns } from "./dns.js";
import { isIpAddress, normalizeHost, poolIndex } from "./host.js";
import { checkKeys } from "./keys.js";

// The command run inside the container; the site's name is added at the end.
// Nautra holds outbound connections to port 443 of addresses on the public internet (`public`
// leaves out this machine, private networks and the cloud's metadata address) and memory to
// 32 MiB (the probe runs in 8 MiB). `public` needs Nautra 0.2.0 or newer.
const PROBE_COMMAND = [
  "nautra", "run", "--allow-net", "public:443", "--memory", "32m", "--timeout", "30s", "/app/pqc-litmus-probe.wasm",
];
const PROBE_TIMEOUT_MS = 28000;              // past this, the probe's process is stopped
const MAX_PARALLEL = 6;                      // checks one container runs at the same time
const INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000; // a container is stopped after 2 minutes unused
const POOL_SIZE = 2;                         // the most containers running at once
const CACHE_TTL_MS = 10 * 60 * 1000;         // how long one site's result is reused
const CACHE_MAX = 500;
const EXTRA_TIMEOUT_MS = 7000;               // how long DNS and the signing keys are waited for; past it they are "not checked"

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

    this.starting ??= this.startAndWait().finally(() => {
      this.starting = undefined;
    });
    await this.starting;

    // One container runs only so many checks at once; the rest are turned away, not queued.
    if (this.running >= MAX_PARALLEL) {
      return json({ error: "The checker is busy. Wait a moment and try again", code: "busy" }, 503);
    }
    this.running++;
    let text = "";
    try {
      // The Worker has already checked the shape of the site's name. It is passed as one
      // argument, with no shell in between.
      // The probe cannot cut short a connection it is waiting on. A site that never answers
      // is stopped here, process and all, by this deadline; nothing has been printed then.
      const process = await container.exec([...PROBE_COMMAND, host], {
        stderr: "ignore",
        env: { HOME: "/home/nautra" },
        signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
      });
      const output = await process.output();
      text = new TextDecoder().decode(output.stdout).trim();
    } catch {
      text = "";
    } finally {
      this.running--;
    }

    let status;
    let body;
    if (!text) {
      status = 504;
      body = JSON.stringify({
        error: "The check did not finish in time. The site did not reply, or it cannot be reached from outside",
        code: "timeout",
      });
    } else {
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        return json(
          { error: "The check returned no result. Wait a moment and try again", code: "check_failed" },
          502,
        );
      }
      status = Number.isInteger(data.status) ? data.status : 502;
      delete data.status;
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

  async startAndWait() {
    const container = this.ctx.container;
    if (!container.running) {
      // Without enableInternet the container cannot reach a site outside.
      // Holding outbound connections to port 443 of public addresses is Nautra's job inside it
      // (--allow-net public:443).
      container.start({
        image: container.images.base,
        instance: this.env.INSTANCE_TYPE || "basic",
        enableInternet: true,
      });
    }
    await container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
    // `running` means only that a start was asked for, so one command is run to see it is ready.
    const ready = await container.exec(["true"], { stdout: "ignore", stderr: "ignore" });
    if ((await ready.exitCode) !== 0) throw new Error("container cannot run commands");
  }
}
