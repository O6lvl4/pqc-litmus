import type { Messages } from "./index";

const date = (ymd: string) => {
  const [y, m, d] = ymd.split("-");
  return `${y}年${Number(m)}月${Number(d)}日`;
};

const RETRY = "少し待ってから、もう一度試してください。";
const ENTER_URL = "URL を入れてください。例: https://example.com";
const PUBLIC_ONLY = "インターネットに公開されているサイトだけを調べられます。";

const PUBLIC_SITES = "調べられるのは、インターネットに公開されているサイトだけです。";
const USE_COMMAND =
  "このページは TLS 1.2 で証明書を読むので、TLS 1.3 だけを受け付けるサーバーは調べられません。コマンドなら調べられます。";

const siteReasons = {
  not_reached: "つながりませんでした",
  no_certificate: "TLS 1.2 では証明書を送ってきませんでした",
  unreadable_certificate: "証明書を読み取れませんでした",
};

const siteAdvice = {
  not_reached: PUBLIC_SITES,
  no_certificate: USE_COMMAND,
  unreadable_certificate: PUBLIC_SITES,
};

export const ja: Messages = {
  header: { language: "言語", theme: "配色", light: "明るく", dark: "暗く" },
  hero: {
    title: [{ text: "サイトの証明書と鍵交換を" }, { text: "確かめる", strong: true }],
    intro: "URL を入れると、そのサイトの証明書を出した認証局の鍵の種類と、鍵交換の方式を調べます。",
    check: "確かめる",
    checking: "調べています…",
  },
  unknown: "わかりませんでした",
  noName: "（名前なし）",
  date,
  time: (iso) =>
    new Intl.DateTimeFormat("ja-JP", {
      dateStyle: "long",
      timeStyle: "medium",
      timeZone: "Asia/Tokyo",
    }).format(new Date(iso)),
  list: (items) => items.join("、"),
  issuerName: (organization, commonName) => `${organization} の ${commonName}`,
  keys: {
    ec: "楕円曲線",
    ecUnknown: "楕円曲線（種類はわからない）",
    rsa: (bits) => `RSA ${bits} ビット`,
  },
  verdict: {
    affected: {
      title: "証明書を替える必要があります",
      body: (key, chromeDate, upper) =>
        `${upper ? `この証明書を出した認証局の鍵は ${key} ですが、その上にある認証局（${upper}）の鍵が P-256 です。` : `この証明書を出した認証局の鍵は ${key} です。`}米政府は 2026年12月2日に、いま使われている暗号に影響する発見が開示されたと発表しました。その翌日に Chrome が、P-256 の鍵を使う認証局を ${date(chromeDate)}から信頼しない予定だと発表しています。証明書がいまのままなら、その日から Chrome でこのサイトを開くと警告画面が出ます。`,
    },
    not_affected: {
      title: "日付の決まった変更の対象ではありません",
      body: (key, chromeDate) =>
        `この証明書を出した認証局の鍵は ${key} です。米政府の 2026年12月2日の発表のあとで日付が決まったのは、P-256 の鍵を使う認証局についての変更です（Chrome が ${date(chromeDate)}から信頼しない予定）。この認証局の鍵は P-256 ではないので、対象ではありません。`,
    },
    unknown: {
      title: "認証局の鍵がわかりませんでした",
      body: () =>
        "サーバーが認証局の証明書を送ってきませんでした。認証局の鍵の種類は、この調べ方ではわかりません。",
    },
  },
  facts: {
    title: "わかったこと",
    site: "調べたサイト",
    issuer: "証明書を出した認証局",
    issuerKey: "その認証局の鍵",
    leafKey: "サーバー証明書の鍵",
    validUntil: (ymd) => `有効期限は ${date(ymd)}まで`,
    keyExchange: "鍵交換",
    hybrid: "耐量子暗号との組み合わせです",
    classical: "従来の方式だけです",
  },
  others: {
    title: "証明書のほかに調べたこと",
    lead: "Web の証明書のほかで、P-256 が使われている場所を調べました。日付の決まった変更はありません。",
    p256Found: (places) => `P-256 を使っている場所：${places}`,
    p256None: "DNSSEC の署名と、公開している署名用の鍵には、P-256 は見つかりませんでした。",
    signingGroup: "署名に使っている鍵",
    caaGroup: "認証局の指定",
    routesGroup: "このページでは調べない経路",
    foot: "メールサーバー、SSH、HTTP/3 の鍵交換は、コマンドで調べられます。",
    commandLink: "コマンドの使い方",
    commandPath: "/blob/main/docs/command.ja.md#ほかの経路を調べる",
  },
  places: {
    dnssec: "DNSSEC の署名",
    dnssecParent: "DNSSEC の署名（上位のドメイン）",
    signingKeys: "公開している署名用の鍵",
  },
  dnssec: {
    label: "DNSSEC の署名",
    unused: "使っていません",
    unusedNote:
      "DNSSEC は、DNS の答えに署名を付ける仕組みです。このサイトの名前には、署名が付いていません。",
    note: "DNSSEC は、DNS の答えに署名を付ける仕組みです。",
    parent: "上位のドメイン",
  },
  signingKeys: {
    label: "公開している署名用の鍵",
    failed: "調べられませんでした",
    none: "見つかりませんでした",
    noneNote:
      "鍵の一覧が置かれる決まった場所（/.well-known/openid-configuration と /.well-known/jwks.json）に、鍵の一覧はありませんでした。",
    note: "ログインや API のトークンに付ける署名を確かめるための鍵です。",
    count: (count) => `${count} 本`,
  },
  caa: {
    label: "証明書を出してよい認証局",
    nobody: "どの認証局にも許していません",
    nobodyNote: "DNS の CAA という設定です。この設定のままでは、新しい証明書を出せません。",
    unset: "指定なし",
    unsetNote: "DNS の CAA という設定がありません。どの認証局でも、このサイトの証明書を出せます。",
    note: "DNS の CAA という設定です。ここにある認証局だけが、このサイトの証明書を出せます。認証局を替えるときは、この設定も直します。",
  },
  mail: {
    label: "メールを受けるサーバー",
    none: "なし",
    noneNote: (domain) => `${domain} には、メールを受けるサーバーの設定がありません。`,
    note: (domain) =>
      `${domain} 宛てのメールを受けます。証明書と鍵交換は、サイトとは別に決まります。`,
  },
  http3: {
    advertised: "案内しています",
    advertisedNote:
      "HTTP/3 は、QUIC という別の経路を使います。鍵交換の設定が、上の結果と違うことがあります。",
    notAdvertised: "案内していません",
    neither: "DNS にも、サーバーの返事にも、HTTP/3 の案内がありませんでした。",
    notInDns: "DNS に、HTTP/3 の案内がありませんでした。",
    notInReply: "サーバーの返事に、HTTP/3 の案内がありませんでした。",
  },
  chain: {
    title: "証明書チェーン",
    mark: "P-256 の鍵を持つ認証局",
    subject: "だれの証明書か",
    issuer: "だれが出したか",
    key: "鍵の種類",
    signature: "署名の方式",
    validity: "有効期限",
  },
  notes: {
    checkedAt: "確かめた時刻：",
    openssl: {
      before: "見ているのは ",
      site: "サイト",
      after:
        " で見られるものと同じです。サーバーが送ってきた証明書だけを見ていて、ブラウザが持っているルート認証局の証明書の鍵は見ていません。",
    },
    scope:
      "証明書と鍵交換は、接続の最初のやりとりだけを見て調べています。ページの中身は取得しません。ほかに読むのは、公開の DNS の答えと、署名用の鍵の一覧だけです。鍵の一覧は、置き場所として決まっている /.well-known/ の下の2つと、そこに書いてある場所を見ます。",
    background:
      "きっかけは、米政府の3つの機関（ONCD・NSA・CISA）が 2026年12月2日に出した共同声明です。米国の AI 企業が、いま使われている一部の暗号に影響する発見を開示した、という内容でした。何が見つかったのかは公表されていません。Web の証明書について日付を決めたのは、その翌日の Chrome の発表です。",
    sources: "出典：",
    statement: "米政府の共同声明",
    chrome: "Chrome の発表",
    separator: "、",
    article: "解説の記事",
  },
  errors: {
    title: "調べられませんでした",
    announce: (message) => `調べられませんでした。${message}`,
    message: (error) => {
      switch (error.code) {
        case "unreachable": {
          const reason = error.reason || "not_reached";
          return `${error.host} は、${siteReasons[reason]}。${siteAdvice[reason]}`;
        }
        case "empty_url":
        case "invalid_url":
          return ENTER_URL;
        case "ip_address":
          return "IP アドレスではなく、サイトの名前（example.com など）で入れてください。";
        case "unsupported_port":
          return "調べられるのは 443 番ポート（ふつうの https）だけです。";
        case "private_host":
          return PUBLIC_ONLY;
        case "not_public":
          return `この名前は、インターネット上の公開アドレスに引けませんでした。${PUBLIC_ONLY}`;
        case "no_certificate":
          return "サーバーから証明書を受け取れませんでした。";
        case "no_api":
          return "調べるサーバーの場所が設定されていません。";
        case "network":
          return `調べるサーバーにつなげませんでした。${RETRY}`;
        case "rate_limited":
          return "回数の上限に達しました。1分ほど待ってから、もう一度試してください。";
        case "timeout":
          return "時間内に調べ終わりませんでした。サイトから返事がないか、外からはつなげないサイトです。";
        case "busy":
          return `混み合っています。${RETRY}`;
        case "not_ready":
          return `調べる側の準備ができていません。${RETRY}`;
        default:
          return RETRY;
      }
    },
  },
};
