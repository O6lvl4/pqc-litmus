// Settings for this site.

// The URL of the API that checks an address (worker/, deployed).
// When you run the API yourself, change this.
// To try it locally, write VITE_PQC_LITMUS_API=http://127.0.0.1:8787 in web/.env.local and that is used instead.
export const API_URL = "https://pqc-litmus.aid-on.org";

// The URL of the explainer article. While it is empty, no link is shown.
export const ARTICLE_URL = "";

// The repository. For the routes the page cannot check itself, it links to the
// command's document there (docs/command*.md), each language to its own (src/i18n/).
export const REPO_URL = "https://github.com/O6lvl4/pqc-litmus";
