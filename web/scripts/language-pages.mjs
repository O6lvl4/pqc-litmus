// Run after `vite build`. Turns the one page the build made into one page per
// language, each at its own path, and an entry page that picks between them.
//
//   dist/index.html      the entry: sends the visitor to their language
//   dist/en/index.html   the page, with English in <head>
//   dist/ja/index.html   the same page, with Japanese in <head>
//   dist/zh/index.html   the same page, with Chinese in <head>
//
// All of them load the same script and stylesheet. The page reads its language
// from the path (src/i18n/). A static host has no rewrites, so each path has to
// be a real file. The words come from src/i18n/languages.json.
//
//   node scripts/language-pages.mjs [dist]

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dist = process.argv[2] || join(here, "..", "dist");
const site = JSON.parse(readFileSync(join(here, "..", "src", "i18n", "languages.json"), "utf8"));
const codes = Object.keys(site.languages);
const built = readFileSync(join(dist, "index.html"), "utf8");

const escape = (text) =>
  text.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

// The address the site is served at, taken from the og:url the page was built with.
const siteUrl = built.match(/<meta\s+property="og:url"\s+content="([^"]+)"/)?.[1];
if (!siteUrl || !siteUrl.endsWith("/")) throw new Error("the built page has no og:url ending in /");

// Everything in <head> that says which language this is. The build's own copies
// are taken out, and one set per language is put back.
const PER_LANGUAGE = [
  /[ \t]*<title>[^<]*<\/title>\n?/g,
  /[ \t]*<meta\s+name="description"\s+content="[^"]*"\s*\/?>\n?/g,
  /[ \t]*<meta\s+property="og:(?:title|description|url|locale|image|image:alt)"\s+content="[^"]*"\s*\/?>\n?/g,
  /[ \t]*<meta\s+name="twitter:image"\s+content="[^"]*"\s*\/?>\n?/g,
  /[ \t]*<link\s+rel="(?:canonical|alternate)"[^>]*>\n?/g,
];

function headFor(code, url) {
  const page = site.languages[code];
  const image = `${siteUrl}${page.image}`;
  return [
    `<title>${escape(page.title)}</title>`,
    `<meta name="description" content="${escape(page.description)}" />`,
    `<link rel="canonical" href="${url}" />`,
    ...codes.map(
      (other) => `<link rel="alternate" hreflang="${other}" href="${siteUrl}${other}/" />`,
    ),
    `<link rel="alternate" hreflang="x-default" href="${siteUrl}" />`,
    `<meta property="og:title" content="${escape(page.title)}" />`,
    `<meta property="og:description" content="${escape(page.description)}" />`,
    `<meta property="og:url" content="${url}" />`,
    `<meta property="og:locale" content="${page.ogLocale}" />`,
    `<meta property="og:image" content="${image}" />`,
    `<meta property="og:image:alt" content="${escape(page.imageAlt)}" />`,
    `<meta name="twitter:image" content="${image}" />`,
  ]
    .map((line) => `    ${line}\n`)
    .join("");
}

// The built page with its language-specific head replaced. `up` is "../" for a
// page one folder down, so its links to the shared files still reach them.
function pageFor(code, url, up) {
  let html = built;
  for (const pattern of PER_LANGUAGE) html = html.replace(pattern, "");
  html = html.replace(/<html\s+lang="[^"]*"/, `<html lang="${site.languages[code].htmlLang}"`);
  html = html.replace(/(<meta\s+name="viewport"[^>]*>\n)/, `$1${headFor(code, url)}`);
  if (up) html = html.replace(/\b(href|src)="\.\//g, `$1="${up}`);
  return html;
}

for (const code of codes) {
  const html = pageFor(code, `${siteUrl}${code}/`, "../");
  for (const once of ["<title>", 'name="description"', 'rel="canonical"', 'property="og:title"']) {
    if (html.split(once).length !== 2) throw new Error(`${code}: expected exactly one ${once}`);
  }
  if (!html.includes('="../assets/'))
    throw new Error(`${code}: the links to the shared files were not rewritten`);
  mkdirSync(join(dist, code), { recursive: true });
  writeFileSync(join(dist, code, "index.html"), html);
}

// The entry page. It carries the default language's <head> for anything that
// reads the page without running it (link previews, search engines), and a
// script that sends a visitor on. Explicit /en/, /ja/ and /zh/ addresses always
// keep the language they name; only this page chooses.
const entryScript = `
    <script>
      // The browser's languages are a preference the visitor set, not a guess from where they are.
      (function () {
        var languages = ${JSON.stringify(codes)};
        var language = null;
        try {
          language = localStorage.getItem(${JSON.stringify(site.storageKey)});
        } catch (error) {}
        if (languages.indexOf(language) < 0) {
          language = ${JSON.stringify(site.default)};
          var preferences = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language];
          for (var i = 0; i < preferences.length; i++) {
            var code = String(preferences[i] || "").toLowerCase().split(/[-_]/)[0];
            if (languages.indexOf(code) >= 0) {
              language = code;
              break;
            }
          }
        }
        location.replace(language + "/" + location.search + location.hash);
      })();
    </script>`;

const entryBody = `
    <main class="language-entry">
      <h1>pqc-litmus</h1>
      <nav>
${codes.map((code) => `        <a href="./${code}/" lang="${site.languages[code].htmlLang}" hreflang="${code}">${escape(site.languages[code].name)}</a>`).join("\n")}
      </nav>
    </main>
    <style>
      .language-entry {
        display: grid;
        min-height: 100dvh;
        place-content: center;
        justify-items: center;
        gap: 22px;
        font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
      }
      .language-entry h1 {
        font-size: 28px;
        font-weight: 700;
        letter-spacing: -0.03em;
      }
      .language-entry nav {
        display: flex;
        gap: 22px;
      }
      .language-entry a {
        color: var(--accent);
        font-size: 14px;
      }
    </style>`;

let entry = pageFor(site.default, siteUrl, "");
entry = entry.replace(/<html\s+lang="[^"]*"/, "$& data-language-entry");
// The page's own script is not needed here: the visitor is leaving for a language's page.
entry = entry.replace(/[ \t]*<script type="module"[^>]*><\/script>\n?/g, "");
// The redirect goes first, so that it does not wait for the stylesheet.
entry = entry.replace(/(<meta charset="[^"]*"\s*\/?>)/, `$1${entryScript}`);
entry = entry.replace(/<div id="root"><\/div>/, entryBody.trimStart());
if (entry.includes('type="module"') || !entry.includes("language-entry"))
  throw new Error("the entry page was not written as expected");
writeFileSync(join(dist, "index.html"), entry);

console.log(
  `language pages: ${codes.map((code) => `${code}/`).join(" ")} and the entry page, for ${siteUrl}`,
);
