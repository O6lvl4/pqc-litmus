// .github/workflows/command.yml から呼ぶ。pqc-litmus が出した JSON を読んで、中身が崩れていないかを確かめる。
//
//   node tests/command-smoke.mjs ファイル...                 崩れていたら失敗する
//   node tests/command-smoke.mjs --report-only ファイル...   どう読めたかを出すだけ
//
// 確かめるのは、JSON として読めること、サイトが example.com と www.cloudflare.com の順に並んでいること
// （-f のファイルが CRLF でも読めている）、日本語の文字（tool の全角かっこ）がそのまま入っていること。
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
  if (!report.tool.includes("（Go ")) found.push(`tool が崩れている: ${report.tool}`);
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
    console.log(`${file}: JSON として読めない（${encoding}）: ${error.message}`);
    failed = true;
    continue;
  }
  const hosts = report.sites.map((site) => site.host).join(",");
  const found = problems(report);
  if (!reportOnly && hosts !== "example.com,www.cloudflare.com") found.push(`サイトの並びが違う: ${hosts}`);
  const kex = report.sites.map((site) => site.kex?.name ?? "なし").join(",");
  console.log(`${file}: ${encoding}、${hosts}、鍵交換 ${kex}、${report.tool}`);
  for (const problem of found) console.log(`  ${problem}`);
  if (found.length > 0) failed = true;
}

if (failed && !reportOnly) process.exit(1);
