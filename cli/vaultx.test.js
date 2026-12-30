import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const exec = promisify(execFile);
const cli = fileURLToPath(new URL("./vaultx.js", import.meta.url));

async function setupCli(t) {
  const home = await mkdtemp(join(tmpdir(), "vaultx-test-"));
  t.after(() => rm(home, { recursive: true, force: true }));
  const server = createServer((req, res) => {
    if (req.url !== "/api/secrets" || req.method !== "GET") {
      res.writeHead(404).end();
      return;
    }
    res.end(JSON.stringify({ secrets: [
      { project_name: "web", environment: "dev", name: "PORT" },
      { project_name: "web", environment: "prod", name: "HOST" },
      { project_name: "api", environment: "dev", name: "URL" }
    ] }));
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  t.after(() => server.close());
  const apiUrl = `http://127.0.0.1:${server.address().port}/api`;
  await mkdir(join(home, ".vaultx"));
  await writeFile(join(home, ".vaultx", "config.json"), JSON.stringify({ apiUrl }));
  return (...args) => exec(process.execPath, [cli, ...args], {
    env: { ...process.env, HOME: home, USERPROFILE: home },
    timeout: 10000
  });
}

test("vaultx rotate asks for login when no token is saved", async (t) => {
  const run = await setupCli(t);
  await assert.rejects(run("rotate"), { code: 1, stderr: /Run vaultx login first/ });
});

test("vaultx list combines project and environment filters", async (t) => {
  const run = await setupCli(t);
  const { stdout } = await run("list", "--project", "web", "--env", "dev");
  assert.equal(stdout.trim(), "web\tdev\tPORT");
});

test("vaultx list explains empty results", async (t) => {
  const run = await setupCli(t);
  const { stdout } = await run("list", "--project", "missing");
  assert.equal(stdout.trim(), "No matching secrets.");
});

test("vaultx run requires an environment before starting a command", async (t) => {
  const run = await setupCli(t);
  await assert.rejects(run("run", "--project", "web", "--", "node", "-v"), {
    code: 1,
    stderr: /vaultx: Missing --env/
  });
});
