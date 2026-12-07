import type { Messages } from "./index";

const date = (ymd: string) => {
  const [y, m, d] = ymd.split("-").map(Number);
  return new Intl.DateTimeFormat("en-US", { dateStyle: "long", timeZone: "UTC" }).format(
    Date.UTC(y, m - 1, d),
  );
};

const RETRY = "Wait a moment and try again.";
const ENTER_URL = "Enter a URL. Example: https://example.com";
const PUBLIC_ONLY = "Only sites open to the internet can be checked.";

// A server that accepts TLS 1.3 only sends its certificate encrypted. The API reads the
// certificate from a TLS 1.2 reply, so it gets none; the command reads either.
const USE_COMMAND =
  "This page reads the certificate over TLS 1.2, so it cannot check a server that accepts TLS 1.3 only. The command can check it.";

const siteReasons = {
  not_reached: "could not be reached",
  no_certificate: "did not send a certificate over TLS 1.2",
  unreadable_certificate: "sent a certificate that could not be read",
};

// What the visitor is told after the reason.
const siteAdvice = {
  not_reached: PUBLIC_ONLY,
  no_certificate: USE_COMMAND,
  unreadable_certificate: PUBLIC_ONLY,
};

export const en: Messages = {
  header: { language: "Language", theme: "Color theme", light: "Light", dark: "Dark" },
  hero: {
    title: [{ text: "Check", strong: true }, { text: " a site's certificate and key exchange" }],
    intro:
      "Enter a URL to see what kind of key the certificate authority that issued the site's certificate uses, and how the site exchanges keys.",
    check: "Check",
    checking: "Checking…",
  },
  unknown: "Could not tell",
  noName: "(no name)",
  date,
  time: (iso) =>
    new Intl.DateTimeFormat("en-US", { dateStyle: "long", timeStyle: "long" }).format(
      new Date(iso),
    ),
  list: (items) => items.join(", "),
  issuerName: (organization, commonName) => `${commonName} (${organization})`,
  keys: {
    ec: "Elliptic curve",
    ecUnknown: "Elliptic curve (curve unknown)",
    rsa: (bits) => `RSA ${bits}-bit`,
  },
  verdict: {
    affected: {
      title: "The certificate needs to be replaced",
      body: (key, chromeDate, upper) =>
        `${upper ? `The CA that issued this certificate uses a ${key} key, but the CA above it (${upper}) uses a P-256 key.` : `The CA that issued this certificate uses a ${key} key.`} On December 2, 2026, the U.S. government announced that a discovery affecting cryptography in use today had been disclosed. The next day, Chrome announced that it plans to stop trusting certificate authorities that use P-256 keys from ${date(chromeDate)}. If the certificate stays as it is, Chrome will show a warning page for this site from that day.`,
    },
    not_affected: {
      title: "Not affected by the change with a set date",
      body: (key, chromeDate) =>
        `The CA that issued this certificate uses a ${key} key. The change that was given a date after the U.S. government's announcement of December 2, 2026 concerns certificate authorities that use P-256 keys (Chrome plans to stop trusting them from ${date(chromeDate)}). This CA's key is not P-256, so it is not affected.`,
    },
    unknown: {
      title: "Could not tell the CA's key",
      body: () =>
        "The server did not send the CA's certificate. This check cannot tell what kind of key the CA uses.",
    },
  },
  facts: {
    title: "What we found",
    site: "Site checked",
    issuer: "Issuing CA",
    issuerKey: "That CA's key",
    leafKey: "Server certificate's key",
    validUntil: (ymd) => `Valid until ${date(ymd)}`,
    keyExchange: "Key exchange",
    hybrid: "A post-quantum hybrid",
    classical: "Classical only",
  },
  others: {
    title: "Other things we checked",
    lead: "We looked for other places where P-256 is used besides the web certificate. None of them has a change with a set date.",
    p256Found: (places) => `Places that use P-256: ${places}`,
    p256None: "No P-256 was found in the DNSSEC signatures or in the published signing keys.",
    signingGroup: "Keys used for signing",
    caaGroup: "Which CAs may issue",
    routesGroup: "Routes this page does not check",
    foot: "The command can check the key exchange of mail servers, SSH and HTTP/3.",
    commandLink: "How to use the command",
    commandPath: "/blob/main/docs/command.md#checking-other-routes",
  },
  places: {
    dnssec: "DNSSEC signatures",
    dnssecParent: "DNSSEC signatures (parent domain)",
    signingKeys: "published signing keys",
  },
  dnssec: {
    label: "DNSSEC signatures",
    unused: "Not used",
    unusedNote: "DNSSEC adds signatures to DNS answers. This site's name is not signed.",
    note: "DNSSEC adds signatures to DNS answers.",
    parent: "parent domain",
  },
  signingKeys: {
    label: "Published signing keys",
    failed: "Could not check",
    none: "None found",
    noneNote:
      "There was no key list at the standard places (/.well-known/openid-configuration and /.well-known/jwks.json).",
    note: "Keys for verifying the signatures on login and API tokens.",
    count: (count) => `×${count}`,
  },
  caa: {
    label: "CAs allowed to issue",
    nobody: "No CA is allowed",
    nobodyNote:
      "This is the DNS setting called CAA. As it stands, no new certificate can be issued.",
    unset: "Not set",
    unsetNote: "There is no CAA setting in DNS. Any CA can issue a certificate for this site.",
    note: "This is the DNS setting called CAA. Only the CAs listed here can issue certificates for this site. When you change CAs, update this setting too.",
  },
  mail: {
    label: "Servers that receive mail",
    none: "None",
    noneNote: (domain) => `${domain} has no setting for servers that receive mail.`,
    note: (domain) =>
      `These receive mail for ${domain}. Their certificates and key exchange are set separately from the site's.`,
  },
  http3: {
    advertised: "Advertised",
    advertisedNote:
      "HTTP/3 uses a separate route called QUIC. Its key exchange settings can differ from the result above.",
    notAdvertised: "Not advertised",
    neither: "Neither DNS nor the server's reply advertised HTTP/3.",
    notInDns: "DNS did not advertise HTTP/3.",
    notInReply: "The server's reply did not advertise HTTP/3.",
  },
  chain: {
    title: "Certificate chain",
    mark: "CA with a P-256 key",
    subject: "Issued to",
    issuer: "Issued by",
    key: "Key type",
    signature: "Signature",
    validity: "Validity",
  },
  notes: {
    checkedAt: "Checked at: ",
    openssl: {
      before: "This looks at the same things you can see with ",
      site: "site",
      after:
        ". It reads only the certificates the server sent, not the keys of the root CA certificates that browsers hold.",
    },
    scope:
      "The certificate and key exchange are read from the first exchange of the connection only. The page's content is not fetched. The only other things read are public DNS answers and the list of signing keys. For the key list, we look at the two standard places under /.well-known/ and the location they point to.",
    background:
      "This started with a joint statement issued on December 2, 2026 by three U.S. government agencies (ONCD, NSA and CISA). It said that a U.S. AI company had disclosed a discovery affecting some of the cryptography in use today. What was found has not been made public. The date for web certificates was set by Chrome's announcement the next day.",
    sources: "Sources: ",
    statement: "U.S. government joint statement",
    chrome: "Chrome's announcement",
    separator: ", ",
    article: "Explainer article",
  },
  errors: {
    title: "Could not check",
    announce: (message) => `Could not check. ${message}`,
    message: (error) => {
      switch (error.code) {
        case "unreachable": {
          const reason = error.reason || "not_reached";
          return `${error.host} ${siteReasons[reason]}. ${siteAdvice[reason]}`;
        }
        case "empty_url":
        case "invalid_url":
          return ENTER_URL;
        case "ip_address":
          return "Enter the site's name (such as example.com), not an IP address.";
        case "unsupported_port":
          return "Only port 443 (ordinary https) can be checked.";
        case "private_host":
          return PUBLIC_ONLY;
        case "not_public":
          return `This name does not lead to a public address on the internet. ${PUBLIC_ONLY}`;
        case "no_certificate":
          return "No certificate was received from the server.";
        case "no_api":
          return "The address of the checking server is not set.";
        case "network":
          return `Could not reach the checking server. ${RETRY}`;
        case "rate_limited":
          return "The request limit was reached. Wait about a minute and try again.";
        case "timeout":
          return "The check did not finish in time. The site did not reply, or it cannot be reached from outside.";
        case "busy":
          return `The checker is busy. ${RETRY}`;
        case "not_ready":
          return `The checker is not ready yet. ${RETRY}`;
        default:
          return RETRY;
      }
    },
  },
};
