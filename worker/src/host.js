// How a site's name is read. Kept apart so that it can be imported outside the Worker too
// (the Node.js tests).

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

// Takes the host name out of what was typed, or returns "" when there is none to read.
// The name returned becomes an argument of the command run inside the container, as it is.
export function normalizeHost(input) {
  let s = String(input || "").trim().toLowerCase();
  if (!s || s.length > 300) return "";
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = "https://" + s;
  let url;
  try {
    url = new URL(s);
  } catch {
    return "";
  }
  if (url.protocol !== "https:" || url.username || url.password) return "";
  if (url.port && url.port !== "443") return "";
  const host = url.hostname;
  if (!HOST_RE.test(host) || host.length > 253) return "";
  if (/^[0-9.]+$/.test(host)) return ""; // an IP address is not taken
  return host;
}

// Whether what was typed is an IP address: lets the answer say why no name could be read.
export function isIpAddress(input) {
  let s = String(input || "").trim().toLowerCase();
  if (!s || s.length > 300) return false;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = "https://" + s;
  try {
    const host = new URL(s).hostname;
    return /^[0-9.]+$/.test(host) || host.startsWith("[");
  } catch {
    return false;
  }
}

// The same site goes to the same container, since each container remembers its own results.
export function poolIndex(host, size) {
  let h = 0;
  for (let i = 0; i < host.length; i++) h = (h * 31 + host.charCodeAt(i)) >>> 0;
  return h % size;
}
