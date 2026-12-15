import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, unlink, rmdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runAction, formatGithubOutput } from "../src/index.mjs";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" }
  });
}

function parseGithubOutputs(content) {
  const lines = content.split("\n");
  const parsed = {};
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line) {
      i += 1;
      continue;
    }
    const heredoc = line.match(/^([^=<]+)<<(.+)$/);
    if (heredoc) {
      const [, key, delimiter] = heredoc;
      const chunks = [];
      i += 1;
      while (i < lines.length && lines[i] !== delimiter) {
        chunks.push(lines[i]);
        i += 1;
      }
      parsed[key] = chunks.join("\n");
      i += 1;
      continue;
    }
    const eq = line.indexOf("=");
    if (eq > 0) {
      parsed[line.slice(0, eq)] = line.slice(eq + 1);
    }
    i += 1;
  }
  return parsed;
}

async function withTempGithubFiles(fn) {
  const dir = await mkdtemp(join(tmpdir(), "moni-watch-action-"));
  const outputFile = join(dir, "github_output.txt");
  const summaryFile = join(dir, "github_summary.md");
  try {
    return await fn({ outputFile, summaryFile });
  } finally {
    for (const f of [outputFile, summaryFile]) {
      try {
        await unlink(f);
      } catch {
        /* file may not have been created */
      }
    }
    try {
      await rmdir(dir);
    } catch {
      /* ignore */
    }
  }
}

function captureLogs() {
  const out = [];
  const err = [];
  return {
    out,
    err,
    stdout: (line) => out.push(line),
    stderr: (line) => err.push(line)
  };
}

test("http mode: passes when status & security headers meet thresholds and writes GITHUB_OUTPUT + GITHUB_STEP_SUMMARY", async () => {
  await withTempGithubFiles(async ({ outputFile, summaryFile }) => {
    let seenUrl = "";
    let seenMethod = "";
    const logs = captureLogs();
    const fetchImpl = async (url, init) => {
      seenUrl = String(url);
      seenMethod = init.method;
      return jsonResponse({
        ok: true,
        url: "https://app.example.com/",
        status: 200,
        up: true,
        latencyMs: 42,
        securityScore: { present: 4, total: 4, missing: [] }
      });
    };

    const res = await runAction(
      {
        INPUT_MODE: "http",
        INPUT_URL: "https://app.example.com",
        "INPUT_EXPECTED-STATUS": "200",
        "INPUT_MIN-SECURITY-HEADERS": "3",
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile
      },
      { fetchImpl, ...logs }
    );

    assert.equal(seenMethod, "GET");
    assert.equal(
      seenUrl,
      "https://monitor.monis.dpdns.org/api/http/check?url=https%3A%2F%2Fapp.example.com"
    );
    assert.equal(res.exitCode, 0);
    assert.equal(res.ok, true);

    const outContent = await readFile(outputFile, "utf8");
    const outMap = parseGithubOutputs(outContent);
    assert.equal(outMap.ok, "true");
    assert.equal(outMap.status, "200");
    assert.equal(outMap["latency-ms"], "42");
    assert.equal(outMap["security-present"], "4");
    assert.equal(JSON.parse(outMap["result-json"]).status, 200);

    const summary = await readFile(summaryFile, "utf8");
    assert.match(summary, /`http` Gate: \*\*PASS\*\*/);
    assert.match(summary, /Security Headers \| `4\/4`/);
  });
});

test("http mode: fails CI with ::error:: when security headers fall below min-security-headers or status mismatches", async () => {
  await withTempGithubFiles(async ({ outputFile, summaryFile }) => {
    const logs = captureLogs();
    const fetchImpl = async () =>
      jsonResponse({
        ok: true,
        url: "https://weak.example.com/",
        status: 503,
        up: false,
        latencyMs: 120,
        securityScore: {
          present: 1,
          total: 4,
          missing: ["strict-transport-security", "content-security-policy", "x-frame-options"]
        }
      });

    const res = await runAction(
      {
        INPUT_MODE: "http",
        INPUT_URL: "https://weak.example.com",
        "INPUT_EXPECTED-STATUS": "200",
        "INPUT_MIN-SECURITY-HEADERS": "3",
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile
      },
      { fetchImpl, ...logs }
    );

    assert.equal(res.exitCode, 1);
    assert.equal(res.ok, false);
    assert.equal(res.failures.length, 2);
    assert.ok(logs.out.some((l) => l.startsWith("::error") && l.includes("Expected HTTP status 200, got 503")));
    assert.ok(logs.out.some((l) => l.startsWith("::error") && l.includes("below min-security-headers=3")));

    const outMap = parseGithubOutputs(await readFile(outputFile, "utf8"));
    assert.equal(outMap.ok, "false");
    assert.equal(outMap["security-present"], "1");

    const summary = await readFile(summaryFile, "utf8");
    assert.match(summary, /\*\*FAIL\*\*/);
    assert.match(summary, /#### Gate Failures/);
  });
});

test("dns mode: passes when SPF & DMARC present and fails when DMARC is missing", async () => {
  await withTempGithubFiles(async ({ outputFile, summaryFile }) => {
    const logsPass = captureLogs();
    const passRes = await runAction(
      {
        INPUT_MODE: "dns",
        INPUT_DOMAIN: "example.com",
        "INPUT_REQUIRE-SPF": "true",
        "INPUT_REQUIRE-DMARC": "true",
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile
      },
      {
        fetchImpl: async (url) => {
          assert.equal(String(url), "https://monitor.monis.dpdns.org/api/dns/check?domain=example.com");
          return jsonResponse({
            ok: true,
            domain: "example.com",
            dnsHash: "9149e03763ce02db78b7cf92df97c85599988ee280706b11010d18ad9662db95",
            spfPresent: true,
            dmarcPresent: true,
            latencyMs: 9
          });
        },
        ...logsPass
      }
    );
    assert.equal(passRes.exitCode, 0);
    const outMap = parseGithubOutputs(await readFile(outputFile, "utf8"));
    assert.equal(outMap.ok, "true");
    assert.equal(outMap["dns-hash"], "9149e03763ce02db78b7cf92df97c85599988ee280706b11010d18ad9662db95");

    const logsFail = captureLogs();
    const failRes = await runAction(
      {
        INPUT_MODE: "dns",
        INPUT_DOMAIN: "nodmarc.example.com",
        INPUT_REQUIRE_SPF: "true",
        INPUT_REQUIRE_DMARC: "true"
      },
      {
        fetchImpl: async () =>
          jsonResponse({
            ok: true,
            domain: "nodmarc.example.com",
            dnsHash: "aaaa",
            spfPresent: true,
            dmarcPresent: false,
            latencyMs: 11
          }),
        ...logsFail
      }
    );
    assert.equal(failRes.exitCode, 1);
    assert.ok(failRes.failures.some((f) => f.includes("DMARC")));
    assert.ok(logsFail.out.some((l) => l.startsWith("::error") && l.includes("DMARC")));
  });
});

test("mcp mode: passes on matching expected-schema-hash and fails on schema drift", async () => {
  const expected = "f80113f4de79739e7e3c23b711dc551c8126aef01d772b4423807db0abf51ed1";
  const logs1 = captureLogs();
  const passRes = await runAction(
    {
      INPUT_MODE: "mcp",
      INPUT_URL: "https://sharp.monis.dpdns.org/mcp",
      "INPUT_EXPECTED-SCHEMA-HASH": expected.toUpperCase()
    },
    {
      fetchImpl: async (url) => {
        assert.equal(
          String(url),
          "https://monitor.monis.dpdns.org/api/check?url=https%3A%2F%2Fsharp.monis.dpdns.org%2Fmcp"
        );
        return jsonResponse({
          ok: true,
          serverName: "sharp",
          serverVersion: "2.1.0",
          toolCount: 3,
          latencyMs: 88,
          schemaHash: expected
        });
      },
      ...logs1
    }
  );
  assert.equal(passRes.exitCode, 0);
  assert.equal(passRes.outputs["schema-hash"], expected);

  const logs2 = captureLogs();
  const driftRes = await runAction(
    {
      INPUT_MODE: "mcp",
      INPUT_URL: "https://sharp.monis.dpdns.org/mcp",
      "INPUT_EXPECTED-SCHEMA-HASH": expected
    },
    {
      fetchImpl: async () =>
        jsonResponse({
          ok: true,
          serverName: "sharp",
          toolCount: 4,
          latencyMs: 91,
          schemaHash: "0000000000000000000000000000000000000000000000000000000000000000"
        }),
      ...logs2
    }
  );
  assert.equal(driftRes.exitCode, 1);
  assert.ok(driftRes.failures[0].includes("MCP schema drift detected"));
  assert.ok(logs2.out.some((l) => l.startsWith("::error") && l.includes("MCP schema drift")));
});

test("diff mode: sends POST /api/diff/check, passes on matching contentHash, fails on content hash change", async () => {
  const hash = "06fe21c5fbf716d5b7fc1ef87cd418a375d9523ad36a951a1e3182a8f42526af";
  let postedBody = null;
  const passRes = await runAction(
    {
      INPUT_MODE: "diff",
      INPUT_URL: "https://example.com/status.json",
      "INPUT_DIFF-MODE": "json",
      "INPUT_DIFF-EXPR": "version",
      "INPUT_EXPECTED-CONTENT-HASH": hash
    },
    {
      fetchImpl: async (url, init) => {
        assert.equal(String(url), "https://monitor.monis.dpdns.org/api/diff/check");
        assert.equal(init.method, "POST");
        postedBody = JSON.parse(init.body);
        return jsonResponse({
          ok: true,
          status: 200,
          mode: "json",
          expr: "version",
          contentHash: hash,
          latencyMs: 25
        });
      },
      ...captureLogs()
    }
  );
  assert.deepEqual(postedBody, {
    url: "https://example.com/status.json",
    mode: "json",
    expr: "version"
  });
  assert.equal(passRes.exitCode, 0);
  assert.equal(passRes.outputs["content-hash"], hash);

  const failRes = await runAction(
    {
      INPUT_MODE: "diff",
      INPUT_URL: "https://example.com/status.json",
      "INPUT_DIFF-MODE": "text",
      "INPUT_EXPECTED-CONTENT-HASH": hash
    },
    {
      fetchImpl: async () =>
        jsonResponse({
          ok: true,
          status: 200,
          contentHash: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
          latencyMs: 31
        }),
      ...captureLogs()
    }
  );
  assert.equal(failRes.exitCode, 1);
  assert.ok(failRes.failures[0].includes("Content hash changed"));
});

test("heartbeat & heartbeat-fail modes: POST /ping/:slug and /ping/:slug/fail with optional message and custom base-url", async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), method: init.method, body: JSON.parse(init.body) });
    const isFail = String(url).endsWith("/fail");
    return jsonResponse({
      ok: true,
      slug: "nightly-backup",
      status: isFail ? "fail" : "up",
      latencyMs: 14
    });
  };

  const upRes = await runAction(
    {
      INPUT_MODE: "heartbeat",
      "INPUT_HEARTBEAT-SLUG": "nightly-backup",
      INPUT_MESSAGE: "Completed 42GB snapshot",
      "INPUT_BASE-URL": "https://custom.monitor.example/"
    },
    { fetchImpl, ...captureLogs() }
  );
  assert.equal(upRes.exitCode, 0);
  assert.equal(upRes.outputs.status, "up");
  assert.deepEqual(calls[0], {
    url: "https://custom.monitor.example/ping/nightly-backup",
    method: "POST",
    body: { message: "Completed 42GB snapshot" }
  });

  const failPingRes = await runAction(
    {
      INPUT_MODE: "heartbeat-fail",
      "INPUT_HEARTBEAT-SLUG": "nightly-backup",
      INPUT_MESSAGE: "Backup step exited 1"
    },
    { fetchImpl, ...captureLogs() }
  );
  assert.equal(failPingRes.exitCode, 0);
  assert.equal(failPingRes.outputs.status, "fail");
  assert.deepEqual(calls[1], {
    url: "https://monitor.monis.dpdns.org/ping/nightly-backup/fail",
    method: "POST",
    body: { message: "Backup step exited 1" }
  });

  const notFoundRes = await runAction(
    {
      INPUT_MODE: "heartbeat",
      "INPUT_HEARTBEAT-SLUG": "missing-slug"
    },
    {
      fetchImpl: async () =>
        jsonResponse({ ok: false, error: { code: "heartbeat_not_found", message: "Unknown heartbeat slug." } }, 404),
      ...captureLogs()
    }
  );
  assert.equal(notFoundRes.exitCode, 1);
  assert.ok(notFoundRes.failures[0].includes("Unknown heartbeat slug."));
});

test("input validation & safe heredoc output formatting", async () => {
  const badMode = await runAction({ INPUT_MODE: "bogus" }, captureLogs());
  assert.equal(badMode.exitCode, 1);
  assert.ok(badMode.failures[0].includes("Invalid 'mode'"));

  const missingUrl = await runAction({ INPUT_MODE: "http" }, captureLogs());
  assert.equal(missingUrl.exitCode, 1);
  assert.ok(missingUrl.failures[0].includes("'url' is required"));

  const multiline = formatGithubOutput("notes", "line1\nline2");
  assert.match(multiline, /^notes<<ghadelimiter_[0-9a-f]{24}\nline1\nline2\nghadelimiter_[0-9a-f]{24}\n$/);
});
