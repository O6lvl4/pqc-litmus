import type { Messages } from "./index";

const date = (ymd: string) => {
  const [y, m, d] = ymd.split("-");
  return `${y}年${Number(m)}月${Number(d)}日`;
};

const RETRY = "请稍候再试。";
const ENTER_URL = "请输入 URL。例如：https://example.com";
const PUBLIC_ONLY = "只能检查在互联网上公开的网站。";

const USE_COMMAND =
  "本页面通过 TLS 1.2 读取证书，因此无法检查只接受 TLS 1.3 的服务器。可以用命令检查。";

const siteReasons = {
  not_reached: "无法连接",
  no_certificate: "未通过 TLS 1.2 发送证书",
  unreadable_certificate: "无法读取证书",
};

const siteAdvice = {
  not_reached: PUBLIC_ONLY,
  no_certificate: USE_COMMAND,
  unreadable_certificate: PUBLIC_ONLY,
};

export const zh: Messages = {
  header: { language: "语言", theme: "配色", light: "浅色", dark: "深色" },
  hero: {
    title: [{ text: "检查", strong: true }, { text: "网站的证书和密钥交换" }],
    intro:
      "输入 URL，即可查看签发该网站证书的证书颁发机构（CA）所用的密钥类型，以及网站的密钥交换方式。",
    check: "检查",
    checking: "正在检查…",
  },
  unknown: "未能确定",
  noName: "（无名称）",
  date,
  time: (iso) =>
    new Intl.DateTimeFormat("zh-CN", { dateStyle: "long", timeStyle: "long" }).format(
      new Date(iso),
    ),
  list: (items) => items.join("、"),
  issuerName: (organization, commonName) => `${organization} 的 ${commonName}`,
  keys: {
    ec: "椭圆曲线",
    ecUnknown: "椭圆曲线（曲线类型未知）",
    rsa: (bits) => `RSA ${bits} 位`,
  },
  verdict: {
    affected: {
      title: "需要更换证书",
      body: (key, chromeDate, upper) =>
        `${upper ? `签发此证书的 CA 使用 ${key} 密钥，但其上级 CA（${upper}）使用 P-256 密钥。` : `签发此证书的 CA 使用 ${key} 密钥。`}美国政府于 2026年12月2日宣布，有人披露了一项影响现行密码技术的发现。次日，Chrome 宣布计划自 ${date(chromeDate)}起不再信任使用 P-256 密钥的证书颁发机构。如果证书保持现状，从那天起用 Chrome 打开此网站时会出现警告页面。`,
    },
    not_affected: {
      title: "不在已确定日期的变更范围内",
      body: (key, chromeDate) =>
        `签发此证书的 CA 使用 ${key} 密钥。在美国政府 2026年12月2日的公告之后确定了日期的，是针对使用 P-256 密钥的证书颁发机构的变更（Chrome 计划自 ${date(chromeDate)}起不再信任）。该 CA 的密钥不是 P-256，因此不在范围内。`,
    },
    unknown: {
      title: "未能确定 CA 的密钥",
      body: () => "服务器没有发送 CA 的证书。用这种检查方式无法得知 CA 的密钥类型。",
    },
  },
  facts: {
    title: "检查结果",
    site: "检查的网站",
    issuer: "签发证书的 CA",
    issuerKey: "该 CA 的密钥",
    leafKey: "服务器证书的密钥",
    validUntil: (ymd) => `有效期至 ${date(ymd)}`,
    keyExchange: "密钥交换",
    hybrid: "与后量子密码的混合方式",
    classical: "仅传统方式",
  },
  others: {
    title: "证书之外的检查",
    lead: "除网站证书外，我们还检查了其他使用 P-256 的地方。这些地方没有已确定日期的变更。",
    p256Found: (places) => `使用 P-256 的地方：${places}`,
    p256None: "在 DNSSEC 签名和公开的签名密钥中没有发现 P-256。",
    signingGroup: "用于签名的密钥",
    caaGroup: "CA 的指定",
    routesGroup: "本页面不检查的途径",
    foot: "邮件服务器、SSH 和 HTTP/3 的密钥交换可以用命令检查。",
    commandLink: "命令的用法",
    commandPath: "/blob/main/docs/command.zh.md#检查其他途径",
  },
  places: {
    dnssec: "DNSSEC 签名",
    dnssecParent: "DNSSEC 签名（上级域名）",
    signingKeys: "公开的签名密钥",
  },
  dnssec: {
    label: "DNSSEC 签名",
    unused: "未使用",
    unusedNote: "DNSSEC 是为 DNS 应答添加签名的机制。此网站的域名没有签名。",
    note: "DNSSEC 是为 DNS 应答添加签名的机制。",
    parent: "上级域名",
  },
  signingKeys: {
    label: "公开的签名密钥",
    failed: "无法检查",
    none: "未找到",
    noneNote:
      "在约定的位置（/.well-known/openid-configuration 和 /.well-known/jwks.json）没有找到密钥列表。",
    note: "用于验证登录和 API 令牌签名的密钥。",
    count: (count) => `${count} 个`,
  },
  caa: {
    label: "允许签发证书的 CA",
    nobody: "不允许任何 CA",
    nobodyNote: "这是 DNS 中名为 CAA 的设置。按当前设置，无法签发新证书。",
    unset: "未指定",
    unsetNote: "DNS 中没有 CAA 设置。任何 CA 都可以为此网站签发证书。",
    note: "这是 DNS 中名为 CAA 的设置。只有这里列出的 CA 才能为此网站签发证书。更换 CA 时，也要修改此设置。",
  },
  mail: {
    label: "接收邮件的服务器",
    none: "无",
    noneNote: (domain) => `${domain} 没有接收邮件的服务器设置。`,
    note: (domain) => `接收发往 ${domain} 的邮件。其证书和密钥交换与网站分别设置。`,
  },
  http3: {
    advertised: "已通告",
    advertisedNote: "HTTP/3 使用名为 QUIC 的另一条途径。其密钥交换设置可能与上面的结果不同。",
    notAdvertised: "未通告",
    neither: "DNS 和服务器的应答中都没有 HTTP/3 的通告。",
    notInDns: "DNS 中没有 HTTP/3 的通告。",
    notInReply: "服务器的应答中没有 HTTP/3 的通告。",
  },
  chain: {
    title: "证书链",
    mark: "使用 P-256 密钥的 CA",
    subject: "证书持有者",
    issuer: "签发者",
    key: "密钥类型",
    signature: "签名算法",
    validity: "有效期",
  },
  notes: {
    checkedAt: "检查时间：",
    openssl: {
      before: "这里看到的内容与 ",
      site: "网站",
      after: " 所见相同。只检查服务器发送的证书，不检查浏览器内置的根 CA 证书的密钥。",
    },
    scope:
      "证书和密钥交换只通过连接最初的握手来检查，不获取页面内容。此外读取的只有公开的 DNS 应答和签名密钥列表。密钥列表查看 /.well-known/ 下约定的两个位置，以及其中写明的位置。",
    background:
      "起因是美国政府的三个机构（ONCD、NSA、CISA）于 2026年12月2日发布的联合声明。声明称，一家美国 AI 公司披露了一项影响部分现行密码技术的发现。具体发现了什么尚未公开。为网站证书确定日期的，是次日 Chrome 的公告。",
    sources: "来源：",
    statement: "美国政府的联合声明",
    chrome: "Chrome 的公告",
    separator: "、",
    article: "解说文章",
  },
  errors: {
    title: "无法检查",
    announce: (message) => `无法检查。${message}`,
    message: (error) => {
      switch (error.code) {
        case "unreachable": {
          const reason = error.reason || "not_reached";
          return `${error.host}：${siteReasons[reason]}。${siteAdvice[reason]}`;
        }
        case "empty_url":
        case "invalid_url":
          return ENTER_URL;
        case "ip_address":
          return "请输入网站的域名（如 example.com），而不是 IP 地址。";
        case "unsupported_port":
          return "只能检查 443 端口（普通的 https）。";
        case "private_host":
          return PUBLIC_ONLY;
        case "not_public":
          return `该域名没有指向互联网上的公开地址。${PUBLIC_ONLY}`;
        case "no_certificate":
          return "未能从服务器收到证书。";
        case "no_api":
          return "未设置检查服务器的地址。";
        case "network":
          return `无法连接检查服务器。${RETRY}`;
        case "rate_limited":
          return "已达到次数上限。请等待约 1 分钟后再试。";
        case "timeout":
          return "未能在限定时间内完成检查。网站没有应答，或无法从外部连接。";
        case "busy":
          return `当前繁忙。${RETRY}`;
        case "not_ready":
          return `检查服务尚未就绪。${RETRY}`;
        default:
          return RETRY;
      }
    },
  },
};
