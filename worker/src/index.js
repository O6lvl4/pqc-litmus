// pqc-litmus の API。
// Worker が入口になり、実際にサイトへつなぐ処理はコンテナに任せる。
// コンテナの中では、Nautra が Almide で書いた wasm（api/）を 1 回の確認につき 1 回動かす。
// Worker の TCP ソケットは Cloudflare の IP 範囲につなげないので、Cloudflare の裏にあるサイトを
// 調べるにはコンテナが要る。
// DNS で見えるもの（dns.js）と、サイトが公開している署名用の鍵（keys.js）は、コンテナを使わずに
// ここから調べて、同じ返事に足す。
import { DurableObject } from "cloudflare:workers";
import { checkDns } from "./dns.js";
import { isIpAddress, normalizeHost, poolIndex } from "./host.js";
import { checkKeys } from "./keys.js";

// コンテナの中で実行するコマンド。最後にサイトの名前を足して使う。
// 外向きの接続は、Nautra が 443 番ポートだけに絞る。メモリは 32 MiB までにする（8 MiB でも動く）。
const PROBE_COMMAND = [
  "nautra", "run", "--allow-net", "*:443", "--memory", "32m", "--timeout", "30s", "/app/pqc-litmus-probe.wasm",
];
const PROBE_TIMEOUT_MS = 28000;              // これを過ぎたら、確認のプロセスを止める
const MAX_PARALLEL = 6;                      // コンテナ 1 つで同時に動かす確認の数
const INACTIVITY_TIMEOUT_MS = 2 * 60 * 1000; // 使われなくなって 2 分でコンテナを止める
const POOL_SIZE = 2;                         // 同時に動かすコンテナの上限
const CACHE_TTL_MS = 10 * 60 * 1000;         // 同じサイトの結果を使い回す時間
const CACHE_MAX = 500;
const EXTRA_TIMEOUT_MS = 7000;               // DNS と署名用の鍵の確認を待つ時間。越えたら「調べられなかった」にする

// 決めた時間までに終わらなかったとき、失敗したときは null を返す。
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
    // error は人が読む文、code はプログラムが読む符号。文は直したり訳したりしてよいが、符号は変えない。
    if (request.method !== "GET") return json({ error: "GET だけを受け付けます", code: "method_not_allowed" }, 405, cors);

    if (url.pathname === "/") {
      return json({ name: "pqc-litmus", usage: "/check?host=example.com" }, 200, cors);
    }
    if (url.pathname !== "/check") return json({ error: "not found", code: "not_found" }, 404, cors);

    const host = normalizeHost(url.searchParams.get("host"));
    if (!host && isIpAddress(url.searchParams.get("host"))) {
      return json({ error: "IP アドレスではなく、サイトの名前を入れてください", code: "ip_address" }, 400, cors);
    }
    if (!host) {
      return json(
        { error: "アドレスを読み取れませんでした。www.example.co.jp のような形で入れてください", code: "invalid_url" },
        400,
        cors,
      );
    }

    if (env.RATE_LIMITER) {
      const key = request.headers.get("cf-connecting-ip") || "unknown";
      const { success } = await env.RATE_LIMITER.limit({ key });
      if (!success) {
        return json(
          { error: "回数の上限に達しました。1分ほど待ってから、もう一度試してください", code: "rate_limited" },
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
        { error: "調べる側の準備ができていません。少し待ってから、もう一度試してください", code: "not_ready" },
        503,
        cors,
      );
    }
  },
};

// コンテナ 1 つを受け持つ Durable Object。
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
    if (!container) return json({ error: "コンテナが設定されていません", code: "check_failed" }, 500);

    const url = new URL(request.url);
    const host = url.searchParams.get("host") || "";
    const hit = this.cache.get(host);
    if (hit && Date.now() - hit.at < CACHE_TTL_MS) {
      return new Response(hit.body, { status: hit.status });
    }

    // コンテナの起動を待つあいだに、DNS と署名用の鍵の確認を進めておく。
    const extras = Promise.all([
      within(checkDns(host), EXTRA_TIMEOUT_MS),
      within(checkKeys(host), EXTRA_TIMEOUT_MS),
    ]);

    this.starting ??= this.startAndWait().finally(() => {
      this.starting = undefined;
    });
    await this.starting;

    // コンテナ 1 つで同時に動かす確認の数を絞る。あふれた分は、待たせずに断る。
    if (this.running >= MAX_PARALLEL) {
      return json({ error: "混み合っています。少し待ってから、もう一度試してください", code: "busy" }, 503);
    }
    this.running++;
    let text = "";
    try {
      // サイトの名前は Worker の側で形を確かめてある。シェルを通さず、引数 1 つとして渡す。
      // 確認のプログラムは、接続の待ち時間を自分では切れない。返事をしないサイトに当たったときは、
      // ここの制限時間でプロセスごと止める。止めたときは、何も出力されていない。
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
        error: "時間内に調べ終わりませんでした。サイトから返事がないか、外からはつなげないサイトです",
        code: "timeout",
      });
    } else {
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        return json(
          { error: "調べる処理が結果を返しませんでした。少し待ってから、もう一度試してください", code: "check_failed" },
          502,
        );
      }
      status = Number.isInteger(data.status) ? data.status : 502;
      delete data.status;
      if (status === 200) {
        // 調べられなかった項目は null になる。証明書の結果は、それでも返す。
        const [dns, signingKeys] = await extras;
        data.dns = dns;
        data.signing_keys = signingKeys;
      }
      body = JSON.stringify(data);
    }
    // つながらなかった結果（502、504）も、同じサイトへの連打を避けるために覚えておく。
    if (status === 200 || status === 502 || status === 504) {
      if (this.cache.size >= CACHE_MAX) this.cache.delete(this.cache.keys().next().value);
      this.cache.set(host, { at: Date.now(), status, body });
    }
    return new Response(body, { status });
  }

  async startAndWait() {
    const container = this.ctx.container;
    if (!container.running) {
      // enableInternet を true にしないと、コンテナから外のサイトへつなげない。
      // 外向きを 443 番だけに絞るのは、コンテナの中の Nautra（--allow-net '*:443'）がする。
      container.start({
        image: container.images.base,
        instance: this.env.INSTANCE_TYPE || "basic",
        enableInternet: true,
      });
    }
    await container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
    // running は「起動を頼んだ」という意味なので、コマンドを 1 つ動かして使える状態かを確かめる。
    const ready = await container.exec(["true"], { stdout: "ignore", stderr: "ignore" });
    if ((await ready.exitCode) !== 0) throw new Error("container cannot run commands");
  }
}
