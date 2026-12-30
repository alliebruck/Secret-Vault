import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { generate } from "otplib";

const tempDir = mkdtempSync(join(tmpdir(), "vault-api-test-"));
process.env.NODE_ENV = "test";
process.env.VAULT_DB_PATH = join(tempDir, "vault.db");

const { app } = await import("./index.js");
const { db } = await import("./db.js");

let server;
let baseUrl;

before(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  const address = server.address();
  baseUrl = `http://127.0.0.1:${address.port}/api`;
});

after(async () => {
  await new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
  db.close();
  rmSync(tempDir, { recursive: true, force: true });
});

async function request(path, { method = "GET", body, cookie, token } = {}) {
  const response = await fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      "content-type": "application/json",
      ...(cookie ? { cookie } : {}),
      ...(token ? { authorization: `Bearer ${token}` } : {})
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await response.json();
  return { response, data };
}

function sessionCookie(response) {
  const cookie = response.headers.get("set-cookie");
  assert.ok(cookie, "expected session cookie");
  return cookie.split(";")[0];
}

async function registerUser(email, password = "correct horse battery staple") {
  const registered = await request("/auth/register", {
    method: "POST",
    body: { email, password }
  });
  assert.equal(registered.response.status, 201);
  return {
    email,
    password,
    cookie: sessionCookie(registered.response)
  };
}

async function createProject(cookie, name) {
  const project = await request("/projects", {
    method: "POST",
    cookie,
    body: { name, description: `${name} service` }
  });
  assert.equal(project.response.status, 201);
  return project.data.project;
}

async function createSecret(cookie, projectId, password, overrides = {}) {
  const created = await request("/secrets", {
    method: "POST",
    cookie,
    body: {
      projectId,
      name: overrides.name || "API_TOKEN",
      environment: overrides.environment || "dev",
      value: overrides.value || "secret-value",
      notes: overrides.notes || "",
      expiresAt: overrides.expiresAt || null,
      password
    }
  });
  assert.equal(created.response.status, 201);
  return created.data.id;
}

async function editSecret(cookie, secretId, password, overrides = {}) {
  const edited = await request(`/secrets/${secretId}`, {
    method: "PUT",
    cookie,
    body: {
      name: overrides.name || "API_TOKEN",
      environment: overrides.environment || "dev",
      value: overrides.value || "rotated-secret-value",
      notes: overrides.notes || "rotated",
      expiresAt: overrides.expiresAt || null,
      reason: overrides.reason || "Test rotation",
      password
    }
  });
  assert.equal(edited.response.status, 200);
  return edited;
}

describe("secret version history", () => {
  test("stores previous encrypted versions that can be revealed and restored", async () => {
    const email = "dev@example.com";
    const password = "correct horse battery staple";

    const registered = await request("/auth/register", {
      method: "POST",
      body: { email, password }
    });
    assert.equal(registered.response.status, 201);
    const cookie = sessionCookie(registered.response);

    const project = await request("/projects", {
      method: "POST",
      cookie,
      body: { name: "billing-api", description: "Billing service" }
    });
    assert.equal(project.response.status, 201);

    const created = await request("/secrets", {
      method: "POST",
      cookie,
      body: {
        projectId: project.data.project.id,
        name: "STRIPE_SECRET_KEY",
        environment: "dev",
        value: "sk_test_old",
        notes: "initial key",
        expiresAt: "2026-12-31",
        password
      }
    });
    assert.equal(created.response.status, 201);

    const secretId = created.data.id;
    const firstSecretRow = db.prepare("SELECT encrypted_value FROM secrets WHERE id = ?").get(secretId);
    assert.ok(firstSecretRow.encrypted_value.includes("AES-256-GCM"));
    assert.ok(!firstSecretRow.encrypted_value.includes("sk_test_old"));

    const edited = await request(`/secrets/${secretId}`, {
      method: "PUT",
      cookie,
      body: {
        name: "STRIPE_SECRET_KEY",
        environment: "dev",
        value: "sk_test_new",
        notes: "rotated key",
        expiresAt: "2027-01-31",
        reason: "Quarterly rotation",
        password
      }
    });
    assert.equal(edited.response.status, 200);

    const versionRows = db.prepare("SELECT * FROM secret_versions WHERE secret_id = ?").all(secretId);
    assert.equal(versionRows.length, 1);
    assert.equal(versionRows[0].version_number, 1);
    assert.equal(versionRows[0].reason, "Quarterly rotation");
    assert.equal(versionRows[0].notes, "initial key");
    assert.ok(versionRows[0].encrypted_value.includes("AES-256-GCM"));
    assert.ok(!versionRows[0].encrypted_value.includes("sk_test_old"));

    const versions = await request(`/secrets/${secretId}/versions`, { cookie });
    assert.equal(versions.response.status, 200);
    assert.equal(versions.data.versions.length, 1);
    assert.equal(versions.data.versions[0].version_number, 1);
    assert.equal(versions.data.versions[0].encrypted_value, undefined);

    const revealedVersion = await request(`/secrets/${secretId}/versions/${versions.data.versions[0].id}/reveal`, {
      method: "POST",
      cookie,
      body: { password }
    });
    assert.equal(revealedVersion.response.status, 200);
    assert.equal(revealedVersion.data.value, "sk_test_old");

    const restored = await request(`/secrets/${secretId}/versions/${versions.data.versions[0].id}/restore`, {
      method: "POST",
      cookie,
      body: { password }
    });
    assert.equal(restored.response.status, 200);

    const revealedCurrent = await request(`/secrets/${secretId}/reveal`, {
      method: "POST",
      cookie,
      body: { password, action: "view" }
    });
    assert.equal(revealedCurrent.response.status, 200);
    assert.equal(revealedCurrent.data.value, "sk_test_old");

    const allVersionRows = db
      .prepare("SELECT reason FROM secret_versions WHERE secret_id = ? ORDER BY version_number")
      .all(secretId);
    assert.deepEqual(
      allVersionRows.map((row) => row.reason),
      ["Quarterly rotation", "Before restore to v1"]
    );

    const auditActions = db
      .prepare("SELECT action FROM audit_logs ORDER BY id")
      .all()
      .map((row) => row.action);
    assert.ok(auditActions.includes("created"));
    assert.ok(auditActions.includes("edited"));
    assert.ok(auditActions.includes("viewed_version"));
    assert.ok(auditActions.includes("restored_version"));
    assert.ok(auditActions.includes("viewed"));
  });
});

describe("security checks", () => {
  test("protected routes require authentication", async () => {
    const routes = [
      request("/me"),
      request("/projects"),
      request("/secrets"),
      request("/audit-logs"),
      request("/mfa/recovery-codes/regenerate", {
        method: "POST",
        body: { password: "anything", token: "000000" }
      }),
      request("/secrets/1/reveal", { method: "POST", body: { password: "anything" } })
    ];

    const results = await Promise.all(routes);
    for (const result of results) {
      assert.equal(result.response.status, 401);
      assert.equal(result.data.error, "Authentication required");
    }
  });

  test("wrong master password cannot reveal or restore secrets", async () => {
    const user = await registerUser("wrong-password@example.com");
    const project = await createProject(user.cookie, "wrong-password-api");
    const secretId = await createSecret(user.cookie, project.id, user.password, {
      value: "original-secret"
    });
    await editSecret(user.cookie, secretId, user.password, {
      value: "new-secret",
      reason: "Create version for negative test"
    });

    const versions = await request(`/secrets/${secretId}/versions`, { cookie: user.cookie });
    assert.equal(versions.response.status, 200);
    const versionId = versions.data.versions[0].id;

    const reveal = await request(`/secrets/${secretId}/reveal`, {
      method: "POST",
      cookie: user.cookie,
      body: { password: "wrong password", action: "view" }
    });
    assert.equal(reveal.response.status, 401);
    assert.equal(reveal.data.error, "Password check failed");

    const restore = await request(`/secrets/${secretId}/versions/${versionId}/restore`, {
      method: "POST",
      cookie: user.cookie,
      body: { password: "wrong password" }
    });
    assert.equal(restore.response.status, 401);
    assert.equal(restore.data.error, "Password check failed");

    const current = await request(`/secrets/${secretId}/reveal`, {
      method: "POST",
      cookie: user.cookie,
      body: { password: user.password, action: "view" }
    });
    assert.equal(current.response.status, 200);
    assert.equal(current.data.value, "new-secret");
  });

  test("deleted secrets cannot be revealed", async () => {
    const user = await registerUser("delete@example.com");
    const project = await createProject(user.cookie, "delete-api");
    const secretId = await createSecret(user.cookie, project.id, user.password, {
      value: "delete-me"
    });

    const deleted = await request(`/secrets/${secretId}`, {
      method: "DELETE",
      cookie: user.cookie
    });
    assert.equal(deleted.response.status, 200);

    const revealed = await request(`/secrets/${secretId}/reveal`, {
      method: "POST",
      cookie: user.cookie,
      body: { password: user.password, action: "view" }
    });
    assert.equal(revealed.response.status, 404);
    assert.equal(revealed.data.error, "Secret not found");
  });

  test("users cannot access another user's secret or version", async () => {
    const owner = await registerUser("owner@example.com");
    const attacker = await registerUser("attacker@example.com");
    const project = await createProject(owner.cookie, "private-api");
    const secretId = await createSecret(owner.cookie, project.id, owner.password, {
      value: "owner-secret"
    });
    await editSecret(owner.cookie, secretId, owner.password, {
      value: "owner-secret-new",
      reason: "Owner rotation"
    });

    const ownerVersions = await request(`/secrets/${secretId}/versions`, { cookie: owner.cookie });
    assert.equal(ownerVersions.response.status, 200);
    const versionId = ownerVersions.data.versions[0].id;

    const listedByAttacker = await request("/secrets", { cookie: attacker.cookie });
    assert.equal(listedByAttacker.response.status, 200);
    assert.equal(listedByAttacker.data.secrets.some((secret) => secret.id === secretId), false);

    const revealByAttacker = await request(`/secrets/${secretId}/reveal`, {
      method: "POST",
      cookie: attacker.cookie,
      body: { password: attacker.password, action: "view" }
    });
    assert.equal(revealByAttacker.response.status, 404);
    assert.equal(revealByAttacker.data.error, "Secret not found");

    const versionsByAttacker = await request(`/secrets/${secretId}/versions`, {
      cookie: attacker.cookie
    });
    assert.equal(versionsByAttacker.response.status, 404);
    assert.equal(versionsByAttacker.data.error, "Secret not found");

    const restoreByAttacker = await request(`/secrets/${secretId}/versions/${versionId}/restore`, {
      method: "POST",
      cookie: attacker.cookie,
      body: { password: attacker.password }
    });
    assert.equal(restoreByAttacker.response.status, 404);
    assert.equal(restoreByAttacker.data.error, "Secret not found");
  });
});

describe("encrypted export", () => {
  test("requires authentication and a valid master password", async () => {
    const unauthenticated = await request("/export", {
      method: "POST",
      body: { password: "anything" }
    });
    assert.equal(unauthenticated.response.status, 401);
    assert.equal(unauthenticated.data.error, "Authentication required");

    const user = await registerUser("export-password@example.com");
    const wrongPassword = await request("/export", {
      method: "POST",
      cookie: user.cookie,
      body: { password: "wrong password" }
    });
    assert.equal(wrongPassword.response.status, 401);
    assert.equal(wrongPassword.data.error, "Password check failed");
  });

  test("downloads only the authenticated user's encrypted vault data", async () => {
    const owner = await registerUser("export-owner@example.com");
    const ownerProject = await createProject(owner.cookie, "export-api");
    const ownerSecretId = await createSecret(owner.cookie, ownerProject.id, owner.password, {
      name: "EXPORT_TOKEN",
      value: "plain-export-secret",
      notes: "owner export note"
    });
    await editSecret(owner.cookie, ownerSecretId, owner.password, {
      name: "EXPORT_TOKEN",
      value: "rotated-export-secret",
      notes: "rotated owner export note"
    });

    const other = await registerUser("export-other@example.com");
    const otherProject = await createProject(other.cookie, "other-export-api");
    await createSecret(other.cookie, otherProject.id, other.password, {
      name: "OTHER_TOKEN",
      value: "other-plain-secret"
    });

    const exported = await request("/export", {
      method: "POST",
      cookie: owner.cookie,
      body: { password: owner.password }
    });
    assert.equal(exported.response.status, 200);

    const payload = exported.data.export;
    const payloadText = JSON.stringify(payload);

    assert.equal(payload.schema, "developer-secret-vault.export.v2");
    assert.ok(payload.keyEnvelope.salt);
    assert.ok(payload.keyEnvelope.encryptedVaultKey.includes("AES-256-GCM"));
    assert.equal(payload.user.email, owner.email);
    assert.equal(payload.projects.some((project) => project.name === "export-api"), true);
    assert.equal(payload.projects.some((project) => project.name === "other-export-api"), false);
    assert.equal(payload.secrets.length, 1);
    assert.equal(payload.secretVersions.length, 1);
    assert.equal(payload.secrets[0].name, "EXPORT_TOKEN");
    assert.equal(payload.secrets[0].project_name, "export-api");
    assert.ok(payload.secrets[0].encrypted_value.includes("AES-256-GCM"));
    assert.ok(payload.secretVersions[0].encrypted_value.includes("AES-256-GCM"));
    assert.equal(payloadText.includes("plain-export-secret"), false);
    assert.equal(payloadText.includes("rotated-export-secret"), false);
    assert.equal(payloadText.includes("other-plain-secret"), false);
    assert.equal(payloadText.includes("export-other@example.com"), false);
    assert.equal(payloadText.includes("OTHER_TOKEN"), false);

    const exportAudit = db
      .prepare("SELECT action, entity_type, metadata FROM audit_logs WHERE user_id = ? AND action = ?")
      .get(db.prepare("SELECT id FROM users WHERE email = ?").get(owner.email).id, "exported");
    assert.equal(exportAudit.action, "exported");
    assert.equal(exportAudit.entity_type, "vault");
    assert.equal(JSON.parse(exportAudit.metadata).secrets, 1);
  });

  test("imports a portable export, preserves versions, and skips conflicts", async () => {
    const password = "same portable backup password";
    const source = await registerUser("import-source@example.com", password);
    const sourceProject = await createProject(source.cookie, "portable-api");
    const sourceSecretId = await createSecret(source.cookie, sourceProject.id, password, {
      name: "PORTABLE_TOKEN",
      value: "portable-old"
    });
    await editSecret(source.cookie, sourceSecretId, password, {
      name: "PORTABLE_TOKEN",
      value: "portable-current",
      reason: "Before backup"
    });
    const exported = await request("/export", {
      method: "POST",
      cookie: source.cookie,
      body: { password }
    });

    const target = await registerUser("import-target@example.com", password);
    const previewed = await request("/import", {
      method: "POST",
      cookie: target.cookie,
      body: { password, export: exported.data.export }
    });
    assert.equal(previewed.response.status, 200);
    assert.deepEqual(previewed.data.preview.summary, {
      projectsCreated: 1,
      projectsReused: 0,
      secretsImported: 1,
      secretsSkipped: 0,
      versionsImported: 1
    });
    assert.equal(previewed.data.preview.projects[0].action, "create");
    assert.equal(previewed.data.preview.secrets[0].action, "import");
    assert.equal((await request("/projects", { cookie: target.cookie })).data.projects.length, 0);
    assert.equal((await request("/secrets", { cookie: target.cookie })).data.secrets.length, 0);
    const targetUserId = db.prepare("SELECT id FROM users WHERE email = ?").get(target.email).id;
    assert.equal(
      db.prepare("SELECT COUNT(*) AS count FROM audit_logs WHERE user_id = ? AND action = 'imported'")
        .get(targetUserId).count,
      0
    );

    const imported = await request("/import", {
      method: "POST",
      cookie: target.cookie,
      body: { password, export: exported.data.export, confirm: true }
    });
    assert.equal(imported.response.status, 200);
    assert.deepEqual(imported.data.summary, {
      projectsCreated: 1,
      projectsReused: 0,
      secretsImported: 1,
      secretsSkipped: 0,
      versionsImported: 1
    });

    const listed = await request("/secrets", { cookie: target.cookie });
    const restored = listed.data.secrets.find((secret) => secret.name === "PORTABLE_TOKEN");
    assert.ok(restored);
    const revealed = await request(`/secrets/${restored.id}/reveal`, {
      method: "POST",
      cookie: target.cookie,
      body: { password, action: "view" }
    });
    assert.equal(revealed.data.value, "portable-current");
    const restoredVersions = await request(`/secrets/${restored.id}/versions`, { cookie: target.cookie });
    assert.equal(restoredVersions.data.versions.length, 1);
    const revealedVersion = await request(
      `/secrets/${restored.id}/versions/${restoredVersions.data.versions[0].id}/reveal`,
      { method: "POST", cookie: target.cookie, body: { password } }
    );
    assert.equal(revealedVersion.data.value, "portable-old");

    const repeated = await request("/import", {
      method: "POST",
      cookie: target.cookie,
      body: { password, export: exported.data.export }
    });
    assert.equal(repeated.response.status, 200);
    assert.equal(repeated.data.preview.summary.projectsReused, 1);
    assert.equal(repeated.data.preview.summary.secretsSkipped, 1);
    assert.equal(repeated.data.preview.summary.versionsImported, 0);
    assert.equal(repeated.data.preview.projects[0].action, "reuse");
    assert.equal(repeated.data.preview.secrets[0].action, "skip");
  });

  test("rejects legacy, wrong-password, and tampered exports", async () => {
    const password = "portable validation password";
    const source = await registerUser("import-validation-source@example.com", password);
    const project = await createProject(source.cookie, "validation-api");
    await createSecret(source.cookie, project.id, password, { value: "validated-secret" });
    const exported = await request("/export", {
      method: "POST", cookie: source.cookie, body: { password }
    });
    const target = await registerUser("import-validation-target@example.com", password);

    const legacy = await request("/import", {
      method: "POST", cookie: target.cookie,
      body: { password, export: { ...exported.data.export, schema: "developer-secret-vault.export.v1" } }
    });
    assert.equal(legacy.response.status, 400);

    const wrongPasswordTarget = await registerUser(
      "import-validation-wrong-password@example.com", "different current password"
    );
    const wrongPassword = await request("/import", {
      method: "POST", cookie: wrongPasswordTarget.cookie,
      body: {
        password: "different current password",
        exportPassword: "not the backup password",
        export: exported.data.export
      }
    });
    assert.equal(wrongPassword.response.status, 400);
    assert.match(wrongPassword.data.error, /different master password/);

    const differentPasswordImport = await request("/import", {
      method: "POST", cookie: wrongPasswordTarget.cookie,
      body: {
        password: "different current password",
        exportPassword: password,
        export: exported.data.export,
        confirm: true
      }
    });
    assert.equal(differentPasswordImport.response.status, 200);
    assert.equal(differentPasswordImport.data.summary.secretsImported, 1);

    const tampered = structuredClone(exported.data.export);
    tampered.secrets[0].encrypted_value = tampered.secrets[0].encrypted_value.replace(/.$/, "x");
    const rejected = await request("/import", {
      method: "POST", cookie: target.cookie, body: { password, export: tampered }
    });
    assert.equal(rejected.response.status, 400);
    assert.equal((await request("/secrets", { cookie: target.cookie })).data.secrets.length, 0);
  });
});

describe("CLI sessions", () => {
  test("vaultx rotate replaces only the current token and keeps its expiration", async () => {
    const { email, password, cookie } = await registerUser("rotate@example.com");
    const browser = await request("/auth/rotate", { method: "POST", cookie });
    assert.equal(browser.response.status, 401);
    const login = await request("/auth/login", {
      method: "POST", body: { email, password, client: "cli" }
    });
    const token = login.data.sessionToken;
    assert.ok(token);
    const session = db.prepare("SELECT id, expires_at FROM sessions WHERE user_id = ? ORDER BY id DESC LIMIT 1");
    const beforeRotation = session.get(login.data.user.id);
    const configPath = join(tempDir, ".vaultx", "config.json");
    mkdirSync(join(tempDir, ".vaultx"));
    writeFileSync(configPath, JSON.stringify({ apiUrl: baseUrl, email, sessionToken: token }));
    const cli = fileURLToPath(new URL("../cli/vaultx.js", import.meta.url));
    const { stdout, stderr } = await promisify(execFile)(process.execPath, [cli, "rotate"], {
      env: { ...process.env, HOME: tempDir, USERPROFILE: tempDir },
      timeout: 10000
    });
    assert.equal(stdout.trim(), "CLI token rotated.");
    assert.equal(stderr, "");
    const saved = JSON.parse(readFileSync(configPath, "utf8"));
    assert.equal(saved.email, email);
    assert.equal(saved.apiUrl, baseUrl);
    assert.ok(saved.sessionToken && saved.sessionToken !== token);
    assert.deepEqual(session.get(login.data.user.id), beforeRotation);
    assert.equal((await request("/me", { token })).response.status, 401);
    assert.equal((await request("/me", { token: saved.sessionToken })).response.status, 200);
    assert.equal((await request("/me", { cookie })).response.status, 200);

    db.prepare("UPDATE sessions SET expires_at = ? WHERE id = ?")
      .run(new Date(Date.now() - 1000).toISOString(), beforeRotation.id);
    const expired = await request("/auth/rotate", { method: "POST", token: saved.sessionToken });
    assert.equal(expired.response.status, 401);
    assert.equal((await request("/me", { token: saved.sessionToken })).response.status, 401);
  });

  test("logout revokes bearer tokens", async () => {
    const registered = await request("/auth/register", {
      method: "POST",
      body: {
        email: "cli@example.com",
        password: "correct horse battery staple",
        client: "cli"
      }
    });
    assert.equal(registered.response.status, 201);
    assert.ok(registered.data.sessionToken);

    const authenticated = await request("/me", { token: registered.data.sessionToken });
    assert.equal(authenticated.response.status, 200);
    assert.equal(authenticated.data.user.email, "cli@example.com");

    const loggedOut = await request("/auth/logout", {
      method: "POST",
      token: registered.data.sessionToken
    });
    assert.equal(loggedOut.response.status, 200);

    const afterLogout = await request("/me", { token: registered.data.sessionToken });
    assert.equal(afterLogout.response.status, 401);
  });
});

describe("TOTP MFA", () => {
  test("password-only login still works when MFA is not enabled", async () => {
    const password = "correct horse battery staple";
    await registerUser("no-mfa@example.com", password);

    const loggedIn = await request("/auth/login", {
      method: "POST",
      body: { email: "no-mfa@example.com", password }
    });
    assert.equal(loggedIn.response.status, 200);
    assert.equal(loggedIn.data.user.email, "no-mfa@example.com");
    assert.equal(loggedIn.data.user.mfaEnabled, false);
    assert.equal(loggedIn.data.mfaRequired, undefined);
  });

  test("enabled MFA blocks password-only login and accepts a valid TOTP code", async () => {
    const password = "correct horse battery staple";
    const user = await registerUser("mfa@example.com", password);

    const setup = await request("/mfa/setup", {
      method: "POST",
      cookie: user.cookie
    });
    assert.equal(setup.response.status, 200);
    assert.ok(setup.data.secret);
    assert.ok(setup.data.otpauthUrl.startsWith("otpauth://totp/"));
    assert.ok(setup.data.qrCode.startsWith("data:image/png;base64,"));

    const badVerify = await request("/mfa/verify", {
      method: "POST",
      cookie: user.cookie,
      body: { token: "000000" }
    });
    assert.equal(badVerify.response.status, 401);

    const token = await generate({ secret: setup.data.secret });
    const verified = await request("/mfa/verify", {
      method: "POST",
      cookie: user.cookie,
      body: { token }
    });
    assert.equal(verified.response.status, 200);
    assert.equal(verified.data.recoveryCodes.length, 10);
    assert.match(verified.data.recoveryCodes[0], /^[A-Z0-9]{5}-[A-Z0-9]{5}$/);

    const mfaUser = db.prepare("SELECT id FROM users WHERE email = ?").get("mfa@example.com");
    const storedRecoveryCodes = db.prepare("SELECT code_hash, used_at FROM mfa_recovery_codes WHERE user_id = ?").all(mfaUser.id);
    assert.equal(storedRecoveryCodes.length, 10);
    assert.equal(storedRecoveryCodes.some((row) => row.code_hash.includes(verified.data.recoveryCodes[0])), false);

    const passwordOnly = await request("/auth/login", {
      method: "POST",
      body: { email: "mfa@example.com", password }
    });
    assert.equal(passwordOnly.response.status, 200);
    assert.equal(passwordOnly.data.mfaRequired, true);
    assert.equal(passwordOnly.data.sessionToken, undefined);

    const wrongCode = await request("/auth/mfa", {
      method: "POST",
      body: { email: "mfa@example.com", password, token: "000000" }
    });
    assert.equal(wrongCode.response.status, 401);

    const loggedIn = await request("/auth/mfa", {
      method: "POST",
      body: { email: "mfa@example.com", password, token: await generate({ secret: setup.data.secret }) }
    });
    assert.equal(loggedIn.response.status, 200);
    assert.equal(loggedIn.data.user.email, "mfa@example.com");
    assert.equal(loggedIn.data.user.mfaEnabled, true);
    sessionCookie(loggedIn.response);
  });

  test("recovery codes can be used once for MFA login", async () => {
    const password = "correct horse battery staple";
    const user = await registerUser("recovery@example.com", password);
    const setup = await request("/mfa/setup", { method: "POST", cookie: user.cookie });
    assert.equal(setup.response.status, 200);

    const enabled = await request("/mfa/verify", {
      method: "POST",
      cookie: user.cookie,
      body: { token: await generate({ secret: setup.data.secret }) }
    });
    assert.equal(enabled.response.status, 200);
    const recoveryCode = enabled.data.recoveryCodes[0];

    const loggedIn = await request("/auth/mfa", {
      method: "POST",
      body: { email: "recovery@example.com", password, token: recoveryCode }
    });
    assert.equal(loggedIn.response.status, 200);
    assert.equal(loggedIn.data.user.email, "recovery@example.com");
    assert.equal(loggedIn.data.recoveryCodesRemaining, 9);

    const reused = await request("/auth/mfa", {
      method: "POST",
      body: { email: "recovery@example.com", password, token: recoveryCode }
    });
    assert.equal(reused.response.status, 401);
  });

  test("regenerating recovery codes invalidates old codes and audits the change", async () => {
    const password = "recovery regeneration password";
    const user = await registerUser("mfa-regenerate@example.com", password);
    const beforeMfa = await request("/mfa/recovery-codes/regenerate", {
      method: "POST",
      cookie: user.cookie,
      body: { password, token: "000000" }
    });
    assert.equal(beforeMfa.response.status, 400);
    assert.equal(beforeMfa.data.error, "Enable MFA before generating recovery codes");

    const setup = await request("/mfa/setup", {
      method: "POST",
      cookie: user.cookie
    });
    const verified = await request("/mfa/verify", {
      method: "POST",
      cookie: user.cookie,
      body: { token: await generate({ secret: setup.data.secret }) }
    });
    assert.equal(verified.response.status, 200);
    const oldRecoveryCode = verified.data.recoveryCodes[0];

    const rejected = await request("/mfa/recovery-codes/regenerate", {
      method: "POST",
      cookie: user.cookie,
      body: {
        password: "wrong password",
        token: await generate({ secret: setup.data.secret })
      }
    });
    assert.equal(rejected.response.status, 401);
    assert.equal(rejected.data.error, "Password or authenticator code check failed");

    const regenerated = await request("/mfa/recovery-codes/regenerate", {
      method: "POST",
      cookie: user.cookie,
      body: {
        password,
        token: await generate({ secret: setup.data.secret })
      }
    });
    assert.equal(regenerated.response.status, 200);
    assert.equal(regenerated.data.recoveryCodes.length, 10);
    assert.notEqual(regenerated.data.recoveryCodes[0], oldRecoveryCode);

    const oldCodeLogin = await request("/auth/mfa", {
      method: "POST",
      body: {
        email: user.email,
        password,
        token: oldRecoveryCode
      }
    });
    assert.equal(oldCodeLogin.response.status, 401);

    const newRecoveryCode = regenerated.data.recoveryCodes[0];
    const newCodeLogin = await request("/auth/mfa", {
      method: "POST",
      body: {
        email: user.email,
        password,
        token: newRecoveryCode
      }
    });
    assert.equal(newCodeLogin.response.status, 200);

    const reusedNewCode = await request("/auth/mfa", {
      method: "POST",
      body: {
        email: user.email,
        password,
        token: newRecoveryCode
      }
    });
    assert.equal(reusedNewCode.response.status, 401);

    const status = await request("/mfa/status", { cookie: user.cookie });
    assert.equal(status.data.recoveryCodesRemaining, 9);
    const userId = db.prepare("SELECT id FROM users WHERE email = ?").get(user.email).id;
    const audit = db.prepare(`
      SELECT metadata FROM audit_logs
      WHERE user_id = ? AND action = 'mfa_recovery_codes_regenerated'
    `).get(userId);
    assert.equal(JSON.parse(audit.metadata).count, 10);
  });

  test("MFA can be disabled with password and current code", async () => {
    const password = "correct horse battery staple";
    const user = await registerUser("disable-mfa@example.com", password);
    const setup = await request("/mfa/setup", { method: "POST", cookie: user.cookie });
    assert.equal(setup.response.status, 200);

    const enabled = await request("/mfa/verify", {
      method: "POST",
      cookie: user.cookie,
      body: { token: await generate({ secret: setup.data.secret }) }
    });
    assert.equal(enabled.response.status, 200);

    const badDisable = await request("/mfa/disable", {
      method: "POST",
      cookie: user.cookie,
      body: { password: "wrong password", token: await generate({ secret: setup.data.secret }) }
    });
    assert.equal(badDisable.response.status, 401);

    const disabled = await request("/mfa/disable", {
      method: "POST",
      cookie: user.cookie,
      body: { password, token: await generate({ secret: setup.data.secret }) }
    });
    assert.equal(disabled.response.status, 200);

    const loggedIn = await request("/auth/login", {
      method: "POST",
      body: { email: "disable-mfa@example.com", password }
    });
    assert.equal(loggedIn.response.status, 200);
    assert.equal(loggedIn.data.user.mfaEnabled, false);
    assert.equal(loggedIn.data.mfaRequired, undefined);
  });
});
