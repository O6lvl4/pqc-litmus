// Called from .github/workflows/command.yml. Reads JSON that pqc-litmus wrote
// with --lang ja and checks that nothing in it was damaged on the way.
//
//   node tests/command-smoke.mjs FILE...                 fails when something is wrong
//   node tests/command-smoke.mjs --report-only FILE...   only prints how each file read
//
// It checks that the file parses as JSON, that the sites are example.com and
// www.cloudflare.com in that order (so a -f list with CRLF line endings was
// read), and that Japanese characters came through intact (the full-width
// parenthesis in `tool`).
import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
const reportOnly = args[0] === "--report-only";
const files = reportOnly ? args.slice(1) : args;

function decode(bytes) {
  const utf16 = bytes[0] === 0xff && bytes[1] === 0xfe;
  const text = utf16 ? bytes.toString("utf16le") : bytes.toString("utf8");
  return { text: text.replace(/^﻿/, ""), encoding: utf16 ? "UTF-16" : "UTF-8" };
}

function problems(report) {
  const found = [];
  if (!report.tool.includes("（Go ")) found.push(`tool is damaged: ${report.tool}`);
  for (const site of report.sites) if (site.error) found.push(`${site.host}: ${site.error}`);
  return found;
}

let failed = false;
for (const file of files) {
  const { text, encoding } = decode(readFileSync(file));
  let report;
  try {
    report = JSON.parse(text);
  } catch (error) {
    console.log(`${file}: not JSON (${encoding}): ${error.message}`);
    failed = true;
    continue;
  }
  const hosts = report.sites.map((site) => site.host).join(",");
  const found = problems(report);
  if (!reportOnly && hosts !== "example.com,www.cloudflare.com") found.push(`wrong sites: ${hosts}`);
  const kex = report.sites.map((site) => site.kex?.name ?? "none").join(",");
  console.log(`${file}: ${encoding}, ${hosts}, key exchange ${kex}, ${report.tool}`);
  for (const problem of found) console.log(`  ${problem}`);
  if (found.length > 0) failed = true;
}

if (failed && !reportOnly) process.exit(1);
