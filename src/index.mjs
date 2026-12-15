#!/usr/bin/env node
/**
 * Moni Watch Cloud — Zero-Dependency Thin-Client GitHub Action (Node 20 ESM)
 * Calls https://monitor.monis.dpdns.org for HTTP security, DNS/SPF/DMARC,
 * MCP schema-drift, page diff, and Cron Dead Man's Switch heartbeats.
 */
import { appendFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const DEFAULT_BASE_URL = "https://monitor.monis.dpdns.org";
const VALID_MODES = new Set([
  "http",
  "dns",
  "mcp",
  "diff",
  "heartbeat",
  "heartbeat-fail"
]);
const VALID_DIFF_MODES = new Set(["text", "json", "regex", "raw"]);
const REQUEST_TIMEOUT_MS = 25_000;

function getInput(env, name, fallback = "") {
  const upper = name.toUpperCase();
  const direct = env[`INPUT_${upper}`];
  if (direct !== undefined && direct !== "") return String(direct).trim();
  const underscored = env[`INPUT_${upper.replaceAll("-", "_")}`];
  if (underscored !== undefined && underscored !== "") return String(underscored).trim();
  return fallback;
}

function parseBool(value, defaultValue = false) {
  if (value === undefined || value === null || value === "") return defaultValue;
  const lower = String(value).trim().toLowerCase();
  if (["true", "1", "yes", "on"].includes(lower)) return true;
  if (["false", "0", "no", "off"].includes(lower)) return false;
  return defaultValue;
}

function parseIntStrict(value, name, { min = null, max = null } = {}) {
  const parsed = Number.parseInt(String(value), 10);
  if (!Number.isFinite(parsed) || String(parsed) !== String(value).trim()) {
    throw new Error(`Input '${name}' must be an integer (got '${value}').`);
  }
  if (min !== null && parsed < min) {
    throw new Error(`Input '${name}' must be >= ${min} (got ${parsed}).`);
  }
  if (max !== null && parsed > max) {
    throw new Error(`Input '${name}' must be <= ${max} (got ${parsed}).`);
  }
  return parsed;
}

function escapeAnnotation(text) {
  return String(text ?? "")
    .replaceAll("%", "%25")
    .replaceAll("\r", "%0D")
    .replaceAll("\n", "%0A");
}

export function formatGithubOutput(key, rawValue) {
  const value = rawValue === undefined || rawValue === null ? "" : String(rawValue);
  if (!/[\r\n]/.test(value) && key !== "result-json") {
    return `${key}=${value}\n`;
  }
  let delimiter = `ghadelimiter_${randomBytes(12).toString("hex")}`;
  while (value.includes(delimiter)) {
    delimiter = `ghadelimiter_${randomBytes(12).toString("hex")}`;
  }
  return `${key}<<${delimiter}\n${value}\n${delimiter}\n`;
}

async function writeGithubOutputs(outputFile, outputs) {
  if (!outputFile) return;
  let payload = "";
  for (const [key, value] of Object.entries(outputs)) {
    payload += formatGithubOutput(key, value);
  }
  await appendFile(outputFile, payload, "utf8");
}

function buildStepSummary({ mode, target, ok, outputs, failures, data }) {
  const badge = ok ? "PASS" : "FAIL";
  const lines = [
    `### Moni Watch Cloud — \`${mode}\` Gate: **${badge}**`,
    "",
    "| Field | Value |",
    "| --- | --- |",
    `| Mode | \`${mode}\` |`,
    `| Target | \`${target || "—"}\` |`,
    `| Verdict | **${badge}** |`
  ];
  if (outputs.status !== "") lines.push(`| Status | \`${outputs.status}\` |`);
  if (outputs["latency-ms"] !== "") lines.push(`| Latency | \`${outputs["latency-ms"]} ms\` |`);
  if (mode === "http" && outputs["security-present"] !== "") {
    const total = data?.securityScore?.total ?? 4;
    const missing = Array.isArray(data?.securityScore?.missing) && data.securityScore.missing.length
      ? ` (missing: \`${data.securityScore.missing.join("`, `")}\`)`
      : "";
    lines.push(`| Security Headers | \`${outputs["security-present"]}/${total}\`${missing} |`);
  }
  if (mode === "dns") {
    lines.push(`| SPF | \`${Boolean(data?.spfPresent)}\` |`);
    lines.push(`| DMARC | \`${Boolean(data?.dmarcPresent)}\` |`);
    if (outputs["dns-hash"]) lines.push(`| DNS Hash | \`${outputs["dns-hash"]}\` |`);
  }
  if (mode === "mcp") {
    if (data?.serverName) lines.push(`| Server | \`${data.serverName}\` (${data.serverVersion || "—"}) |`);
    if (typeof data?.toolCount === "number") lines.push(`| Tools | \`${data.toolCount}\` |`);
    if (outputs["schema-hash"]) lines.push(`| Schema Hash | \`${outputs["schema-hash"]}\` |`);
  }
  if (mode === "diff" && outputs["content-hash"]) {
    lines.push(`| Content Hash | \`${outputs["content-hash"]}\` |`);
  }
  if (failures.length > 0) {
    lines.push("", "#### Gate Failures");
    for (const reason of failures) {
      lines.push(`- ${reason}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}

async function fetchJson(fetchImpl, url, init = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const started = Date.now();
  try {
    const response = await fetchImpl(url, {
      ...init,
      headers: {
        accept: "application/json",
        "user-agent": "moni-watch-action/1.0.0",
        ...(init.headers || {})
      },
      signal: controller.signal
    });
    const elapsedMs = Date.now() - started;
    const text = await response.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { ok: false, rawBody: text.slice(0, 500) };
    }
    return { response, data, elapsedMs };
  } finally {
    clearTimeout(timer);
  }
}

function emptyOutputs() {
  return {
    ok: "false",
    status: "",
    "latency-ms": "",
    "schema-hash": "",
    "content-hash": "",
    "dns-hash": "",
    "security-present": "",
    "result-json": "{}"
  };
}

export async function runAction(
  env = process.env,
  {
    fetchImpl = globalThis.fetch,
    stdout = (line) => process.stdout.write(`${line}\n`),
    stderr = (line) => process.stderr.write(`${line}\n`)
  } = {}
) {
  const outputs = emptyOutputs();
  const failures = [];
  const mode = getInput(env, "mode").toLowerCase();
  const baseUrl = getInput(env, "base-url", DEFAULT_BASE_URL).replace(/\/+$/, "");
  const targetUrl = getInput(env, "url");
  const domain = getInput(env, "domain");
  const slug = getInput(env, "heartbeat-slug");
  const message = getInput(env, "message");

  let targetLabel = targetUrl || domain || slug;
  let data = null;

  try {
    if (!VALID_MODES.has(mode)) {
      throw new Error(
        `Invalid 'mode' input '${mode}'. Must be one of: ${[...VALID_MODES].join(", ")}.`
      );
    }

    let reqUrl = "";
    let reqInit = { method: "GET" };

    if (mode === "http") {
      if (!targetUrl) throw new Error("Input 'url' is required when mode='http'.");
      targetLabel = targetUrl;
      reqUrl = `${baseUrl}/api/http/check?url=${encodeURIComponent(targetUrl)}`;
    } else if (mode === "dns") {
      if (!domain) throw new Error("Input 'domain' is required when mode='dns'.");
      targetLabel = domain;
      reqUrl = `${baseUrl}/api/dns/check?domain=${encodeURIComponent(domain)}`;
    } else if (mode === "mcp") {
      if (!targetUrl) throw new Error("Input 'url' is required when mode='mcp'.");
      targetLabel = targetUrl;
      reqUrl = `${baseUrl}/api/check?url=${encodeURIComponent(targetUrl)}`;
    } else if (mode === "diff") {
      if (!targetUrl) throw new Error("Input 'url' is required when mode='diff'.");
      const diffMode = getInput(env, "diff-mode", "text").toLowerCase();
      if (!VALID_DIFF_MODES.has(diffMode)) {
        throw new Error(
          `Invalid 'diff-mode' input '${diffMode}'. Must be one of: ${[...VALID_DIFF_MODES].join(", ")}.`
        );
      }
      const diffExpr = getInput(env, "diff-expr", "");
      targetLabel = targetUrl;
      reqUrl = `${baseUrl}/api/diff/check`;
      reqInit = {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: targetUrl, mode: diffMode, expr: diffExpr })
      };
    } else if (mode === "heartbeat" || mode === "heartbeat-fail") {
      if (!slug) {
        throw new Error(`Input 'heartbeat-slug' is required when mode='${mode}'.`);
      }
      targetLabel = slug;
      const suffix = mode === "heartbeat-fail" ? "/fail" : "";
      reqUrl = `${baseUrl}/ping/${encodeURIComponent(slug)}${suffix}`;
      reqInit = {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(message ? { message } : {})
      };
    }

    const { response, data: respData, elapsedMs } = await fetchJson(fetchImpl, reqUrl, reqInit);
    data = respData;
    outputs["result-json"] = JSON.stringify(data ?? {});

    const latency =
      typeof data?.latencyMs === "number" && Number.isFinite(data.latencyMs)
        ? Math.round(data.latencyMs)
        : elapsedMs;
    outputs["latency-ms"] = String(latency);

    if (!response.ok || data?.ok === false) {
      const errMsg =
        data?.error?.message ||
        data?.error?.code ||
        `Moni Watch Cloud returned HTTP ${response.status}.`;
      failures.push(`Probe failed (HTTP ${response.status}): ${errMsg}`);
    }

    if (mode === "http") {
      const actualStatus = data?.status;
      if (actualStatus !== undefined && actualStatus !== null) {
        outputs.status = String(actualStatus);
      }
      const secPresent = Number(data?.securityScore?.present ?? 0);
      outputs["security-present"] = String(Number.isFinite(secPresent) ? secPresent : 0);

      if (failures.length === 0) {
        const expectedStatusRaw = getInput(env, "expected-status", "200");
        if (expectedStatusRaw && expectedStatusRaw.toLowerCase() !== "any") {
          const expectedStatus = parseIntStrict(expectedStatusRaw, "expected-status", {
            min: 100,
            max: 599
          });
          if (Number(actualStatus) !== expectedStatus) {
            failures.push(
              `Expected HTTP status ${expectedStatus}, got ${actualStatus ?? "none"}.`
            );
          }
        }
        const minSecRaw = getInput(env, "min-security-headers", "0");
        const minSec = parseIntStrict(minSecRaw, "min-security-headers", { min: 0, max: 4 });
        if (secPresent < minSec) {
          const missing = Array.isArray(data?.securityScore?.missing)
            ? ` (missing: ${data.securityScore.missing.join(", ")})`
            : "";
          failures.push(
            `Security headers score ${secPresent}/4 is below min-security-headers=${minSec}${missing}.`
          );
        }
      }
    } else if (mode === "dns") {
      outputs.status = response.ok && data?.ok !== false ? "ok" : String(response.status);
      if (typeof data?.dnsHash === "string") outputs["dns-hash"] = data.dnsHash;

      if (failures.length === 0) {
        const requireSpf = parseBool(getInput(env, "require-spf", "false"), false);
        const requireDmarc = parseBool(getInput(env, "require-dmarc", "false"), false);
        if (requireSpf && !data?.spfPresent) {
          failures.push(`SPF TXT record is missing for domain '${domain}'.`);
        }
        if (requireDmarc && !data?.dmarcPresent) {
          failures.push(`DMARC (_dmarc) TXT record is missing for domain '${domain}'.`);
        }
      }
    } else if (mode === "mcp") {
      outputs.status = response.ok && data?.ok !== false ? "ok" : String(response.status);
      if (typeof data?.schemaHash === "string") outputs["schema-hash"] = data.schemaHash;

      if (failures.length === 0) {
        const expectedSchema = getInput(env, "expected-schema-hash", "");
        if (expectedSchema) {
          const actualSchema = String(data?.schemaHash || "");
          if (actualSchema.toLowerCase() !== expectedSchema.toLowerCase()) {
            failures.push(
              `MCP schema drift detected: expected '${expectedSchema}', got '${actualSchema || "none"}'.`
            );
          }
        }
      }
    } else if (mode === "diff") {
      if (data?.status !== undefined && data?.status !== null) {
        outputs.status = String(data.status);
      }
      if (typeof data?.contentHash === "string") outputs["content-hash"] = data.contentHash;

      if (failures.length === 0) {
        const expectedContent = getInput(env, "expected-content-hash", "");
        if (expectedContent) {
          const actualContent = String(data?.contentHash || "");
          if (actualContent.toLowerCase() !== expectedContent.toLowerCase()) {
            failures.push(
              `Content hash changed: expected '${expectedContent}', got '${actualContent || "none"}'.`
            );
          }
        }
      }
    } else if (mode === "heartbeat" || mode === "heartbeat-fail") {
      outputs.status =
        typeof data?.status === "string"
          ? data.status
          : response.ok && data?.ok !== false
            ? mode === "heartbeat-fail"
              ? "fail"
              : "up"
            : String(response.status);
    }
  } catch (error) {
    const msg = error?.name === "AbortError"
      ? `Request to Moni Watch Cloud timed out after ${REQUEST_TIMEOUT_MS}ms.`
      : error?.message || String(error);
    failures.push(msg);
    if (!data) {
      data = { ok: false, error: { message: msg } };
      outputs["result-json"] = JSON.stringify(data);
    }
  }

  const ok = failures.length === 0;
  outputs.ok = ok ? "true" : "false";

  const summary = buildStepSummary({
    mode: mode || "unknown",
    target: targetLabel,
    ok,
    outputs,
    failures,
    data
  });

  await writeGithubOutputs(env.GITHUB_OUTPUT, outputs);
  if (env.GITHUB_STEP_SUMMARY) {
    await appendFile(env.GITHUB_STEP_SUMMARY, `${summary}\n`, "utf8");
  }

  if (ok) {
    stdout(
      `Moni Watch Cloud [${mode}] PASS (${targetLabel}) status=${outputs.status || "ok"} latency=${outputs["latency-ms"] || "0"}ms`
    );
  } else {
    for (const reason of failures) {
      stdout(`::error title=Moni Watch Cloud (${mode || "invalid"})::${escapeAnnotation(reason)}`);
      stderr(`FAIL: ${reason}`);
    }
  }

  return {
    exitCode: ok ? 0 : 1,
    ok,
    outputs,
    failures,
    summary,
    data
  };
}

const isMain =
  process.argv[1] &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const result = await runAction(process.env);
  process.exitCode = result.exitCode;
}
