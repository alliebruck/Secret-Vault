import argon2 from "argon2";
import cookieParser from "cookie-parser";
import cors from "cors";
import express from "express";
import rateLimit from "express-rate-limit";
import { pathToFileURL } from "node:url";
import { generateSecret, generateURI, verify } from "otplib";
import QRCode from "qrcode";
import { db, getSessionUser, logAudit } from "./db.js";
import {
  decryptJson,
  encryptJson,
  hashToken,
  makeVaultKeyEnvelope,
  randomToken,
  unwrapVaultKey
} from "./crypto.js";

export const app = express();
const PORT = process.env.PORT || 4000;
const SESSION_DAYS = 7;
const TOTP_ISSUER = "Developer Secret Vault";
const RECOVERY_CODE_COUNT = 10;
const RECOVERY_CODE_LENGTH = 10;

app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());
app.use(
  cors({
    origin(origin, callback) {
      if (!origin || /^http:\/\/localhost:\d+$/.test(origin)) {
        return callback(null, true);
      }
      return callback(new Error("Not allowed by CORS"));
    },
    credentials: true
  })
);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: process.env.NODE_ENV === "test" ? 1000 : 12,
  standardHeaders: true,
  legacyHeaders: false
});

function sessionCookieOptions() {
  return {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: SESSION_DAYS * 24 * 60 * 60 * 1000
  };
}

function getBearerToken(req) {
  const authHeader = req.get("authorization") || "";
  return authHeader.startsWith("Bearer ") ? authHeader.slice("Bearer ".length) : "";
}

function requireAuth(req, res, next) {
  const token = getBearerToken(req) || req.cookies.session;
  if (!token) return res.status(401).json({ error: "Authentication required" });

  const user = getSessionUser(hashToken(token));
  if (!user) return res.status(401).json({ error: "Authentication required" });

  req.user = user;
  next();
}

async function verifyPasswordAndGetVaultKey(userId, password) {
  const user = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(userId);

  if (!user || !(await argon2.verify(user.password_hash, password))) {
    throw new Error("Invalid password");
  }

  return unwrapVaultKey(password, user.vault_key_salt, user.encrypted_vault_key);
}

function createSession(userId, res) {
  const token = randomToken();
  const tokenHash = hashToken(token);
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000).toISOString();

  db.prepare(`
    INSERT INTO sessions (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  `).run(userId, tokenHash, expiresAt);

  res.cookie("session", token, sessionCookieOptions());
  return token;
}

function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    mfaEnabled: Boolean(user.totp_enabled)
  };
}

async function verifyTotp(secret, token) {
  try {
    const result = await verify({ secret, token: String(token || "").replace(/\s/g, "") });
    return result.valid;
  } catch {
    return false;
  }
}

function normalizeRecoveryCode(code) {
  return String(code || "").replace(/[^a-zA-Z0-9]/g, "").toUpperCase();
}

function makeRecoveryCode() {
  let code = "";
  while (code.length < RECOVERY_CODE_LENGTH) {
    code += randomToken(8).replace(/[^a-zA-Z0-9]/g, "").toUpperCase();
  }
  const compact = code.slice(0, RECOVERY_CODE_LENGTH);
  return `${compact.slice(0, 5)}-${compact.slice(5)}`;
}

function createRecoveryCodes(userId) {
  const codes = [];
  db.prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?").run(userId);

  for (let index = 0; index < RECOVERY_CODE_COUNT; index += 1) {
    const code = makeRecoveryCode();
    codes.push(code);
    db.prepare(`
      INSERT INTO mfa_recovery_codes (user_id, code_hash)
      VALUES (?, ?)
    `).run(userId, hashToken(normalizeRecoveryCode(code)));
  }

  return codes;
}

function getRecoveryCodesRemaining(userId) {
  const row = db
    .prepare("SELECT COUNT(*) AS remaining FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL")
    .get(userId);
  return row.remaining;
}

function consumeRecoveryCode(userId, code) {
  const normalized = normalizeRecoveryCode(code);
  if (!normalized) return false;

  const result = db.prepare(`
    UPDATE mfa_recovery_codes
    SET used_at = CURRENT_TIMESTAMP
    WHERE user_id = ? AND code_hash = ? AND used_at IS NULL
  `).run(userId, hashToken(normalized));
  return result.changes === 1;
}

function getSecretForUser(secretId, userId) {
  return db
    .prepare("SELECT * FROM secrets WHERE id = ? AND user_id = ?")
    .get(secretId, userId);
}

function getNextSecretVersion(secretId) {
  const row = db
    .prepare("SELECT COALESCE(MAX(version_number), 0) + 1 AS next_version FROM secret_versions WHERE secret_id = ?")
    .get(secretId);
  return row.next_version;
}

function saveSecretVersion(secret, reason) {
  db.prepare(`
    INSERT INTO secret_versions (
      secret_id, user_id, version_number, name, environment,
      encrypted_value, notes, expires_at, reason
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    secret.id,
    secret.user_id,
    getNextSecretVersion(secret.id),
    secret.name,
    secret.environment,
    secret.encrypted_value,
    secret.notes,
    secret.expires_at,
    reason
  );
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/auth/register", authLimiter, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password || password.length < 10) {
    return res.status(400).json({ error: "Use an email and a password with at least 10 characters" });
  }

  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  const envelope = makeVaultKeyEnvelope(password);

  try {
    const result = db.prepare(`
      INSERT INTO users (email, password_hash, vault_key_salt, encrypted_vault_key)
      VALUES (?, ?, ?, ?)
    `).run(email.toLowerCase(), passwordHash, envelope.salt, envelope.encryptedVaultKey);

    const sessionToken = createSession(result.lastInsertRowid, res);
    logAudit(result.lastInsertRowid, "registered", "user", result.lastInsertRowid);
    res.status(201).json({
      user: { id: result.lastInsertRowid, email: email.toLowerCase(), mfaEnabled: false },
      sessionToken: req.body.client === "cli" ? sessionToken : undefined
    });
  } catch (error) {
    res.status(409).json({ error: "That email is already registered" });
  }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(String(email || "").toLowerCase());

  if (!user || !(await argon2.verify(user.password_hash, password || ""))) {
    return res.status(401).json({ error: "Invalid email or password" });
  }

  if (user.totp_enabled) {
    return res.json({ mfaRequired: true, email: user.email });
  }

  const sessionToken = createSession(user.id, res);
  logAudit(user.id, "logged_in", "user", user.id);
  res.json({
    user: publicUser(user),
    sessionToken: req.body.client === "cli" ? sessionToken : undefined
  });
});

app.post("/api/auth/mfa", authLimiter, async (req, res) => {
  const { email, password, token } = req.body;
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(String(email || "").toLowerCase());

  if (
    !user ||
    !user.totp_enabled ||
    !(await argon2.verify(user.password_hash, password || ""))
  ) {
    return res.status(401).json({ error: "Invalid email, password, or authenticator code" });
  }

  let usedRecoveryCode = false;
  if (!(await verifyTotp(user.totp_secret, token))) {
    usedRecoveryCode = consumeRecoveryCode(user.id, token);
  }

  if (!usedRecoveryCode && !(await verifyTotp(user.totp_secret, token))) {
    return res.status(401).json({ error: "Invalid email, password, or authenticator code" });
  }

  const sessionToken = createSession(user.id, res);
  logAudit(user.id, usedRecoveryCode ? "logged_in_recovery_code" : "logged_in_mfa", "user", user.id);
  res.json({
    user: publicUser(user),
    sessionToken: req.body.client === "cli" ? sessionToken : undefined,
    recoveryCodesRemaining: usedRecoveryCode ? getRecoveryCodesRemaining(user.id) : undefined
  });
});

app.post("/api/auth/rotate", requireAuth, (req, res) => {
  const current = getBearerToken(req);
  if (!current) return res.status(401).json({ error: "CLI session required" });

  const sessionToken = randomToken();
  const result = db.prepare(`
    UPDATE sessions SET token_hash = ?
    WHERE user_id = ? AND token_hash = ? AND julianday(expires_at) > julianday('now')
  `).run(hashToken(sessionToken), req.user.id, hashToken(current));
  if (!result.changes) return res.status(401).json({ error: "Authentication required" });
  logAudit(req.user.id, "cli_token_rotated", "user", req.user.id);
  res.set("Cache-Control", "no-store").json({ sessionToken });
});

app.post("/api/auth/logout", requireAuth, (req, res) => {
  const token = getBearerToken(req) || req.cookies.session;
  db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(token));
  res.clearCookie("session", sessionCookieOptions());
  logAudit(req.user.id, "logged_out", "user", req.user.id);
  res.json({ ok: true });
});

app.get("/api/me", requireAuth, (req, res) => {
  const user = db.prepare("SELECT id, email, totp_enabled FROM users WHERE id = ?").get(req.user.id);
  res.json({ user: publicUser(user) });
});

app.get("/api/mfa/status", requireAuth, (req, res) => {
  const user = db.prepare("SELECT totp_enabled FROM users WHERE id = ?").get(req.user.id);
  res.json({
    enabled: Boolean(user.totp_enabled),
    recoveryCodesRemaining: Boolean(user.totp_enabled) ? getRecoveryCodesRemaining(req.user.id) : 0
  });
});

app.post("/api/mfa/setup", requireAuth, async (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
  if (user.totp_enabled) return res.status(409).json({ error: "MFA is already enabled" });

  const secret = generateSecret();
  const otpauthUrl = generateURI({ issuer: TOTP_ISSUER, label: user.email, secret });
  const qrCode = await QRCode.toDataURL(otpauthUrl);

  db.prepare("UPDATE users SET totp_pending_secret = ? WHERE id = ?").run(secret, req.user.id);
  logAudit(req.user.id, "mfa_setup_started", "user", req.user.id);
  res.json({ secret, otpauthUrl, qrCode });
});

app.post("/api/mfa/verify", requireAuth, async (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
  if (user.totp_enabled) return res.status(409).json({ error: "MFA is already enabled" });
  if (!user.totp_pending_secret) return res.status(400).json({ error: "Start MFA setup first" });
  if (!(await verifyTotp(user.totp_pending_secret, req.body.token))) {
    return res.status(401).json({ error: "Invalid authenticator code" });
  }

  db.prepare("BEGIN").run();
  let recoveryCodes;
  try {
    db.prepare(`
      UPDATE users
      SET totp_secret = ?, totp_pending_secret = NULL, totp_enabled = 1, totp_enabled_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(user.totp_pending_secret, req.user.id);
    recoveryCodes = createRecoveryCodes(req.user.id);
    db.prepare("COMMIT").run();
  } catch (error) {
    db.prepare("ROLLBACK").run();
    throw error;
  }
  logAudit(req.user.id, "mfa_enabled", "user", req.user.id);
  res.json({ ok: true, recoveryCodes });
});

app.post("/api/mfa/disable", requireAuth, async (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
  if (!user.totp_enabled) return res.status(400).json({ error: "MFA is not enabled" });

  const passwordOk = await argon2.verify(user.password_hash, req.body.password || "");
  if (!passwordOk || !(await verifyTotp(user.totp_secret, req.body.token))) {
    return res.status(401).json({ error: "Password or authenticator code check failed" });
  }

  db.prepare("BEGIN").run();
  try {
    db.prepare(`
      UPDATE users
      SET totp_secret = NULL, totp_pending_secret = NULL, totp_enabled = 0, totp_enabled_at = NULL
      WHERE id = ?
    `).run(req.user.id);
    db.prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?").run(req.user.id);
    db.prepare("COMMIT").run();
  } catch (error) {
    db.prepare("ROLLBACK").run();
    throw error;
  }
  logAudit(req.user.id, "mfa_disabled", "user", req.user.id);
  res.json({ ok: true });
});

app.post("/api/mfa/recovery-codes/regenerate", requireAuth, async (req, res) => {
  const user = db.prepare("SELECT * FROM users WHERE id = ?").get(req.user.id);
  if (!user.totp_enabled) {
    return res.status(400).json({ error: "Enable MFA before generating recovery codes" });
  }

  const passwordOk = await argon2.verify(user.password_hash, req.body.password || "");
  if (!passwordOk || !(await verifyTotp(user.totp_secret, req.body.token))) {
    return res.status(401).json({ error: "Password or authenticator code check failed" });
  }

  db.prepare("BEGIN").run();
  let recoveryCodes;
  try {
    recoveryCodes = createRecoveryCodes(req.user.id);
    db.prepare("COMMIT").run();
  } catch (error) {
    db.prepare("ROLLBACK").run();
    throw error;
  }

  logAudit(req.user.id, "mfa_recovery_codes_regenerated", "user", req.user.id, {
    count: recoveryCodes.length
  });
  res.json({ recoveryCodes });
});

app.post("/api/export", requireAuth, async (req, res) => {
  try {
    await verifyPasswordAndGetVaultKey(req.user.id, req.body.password || "");
  } catch (error) {
    return res.status(401).json({ error: "Password check failed" });
  }

  const projects = db.prepare(`
    SELECT id, name, description, created_at
    FROM projects
    WHERE user_id = ?
    ORDER BY name
  `).all(req.user.id);

  const secrets = db.prepare(`
    SELECT secrets.id, secrets.project_id, projects.name AS project_name,
           secrets.name, secrets.environment, secrets.encrypted_value,
           secrets.notes, secrets.expires_at, secrets.updated_at, secrets.created_at
    FROM secrets
    JOIN projects ON projects.id = secrets.project_id
    WHERE secrets.user_id = ?
    ORDER BY projects.name, secrets.environment, secrets.name
  `).all(req.user.id);

  const secretVersions = db.prepare(`
    SELECT secret_versions.id, secret_versions.secret_id, secrets.name AS current_secret_name,
           secret_versions.version_number, secret_versions.name, secret_versions.environment,
           secret_versions.encrypted_value, secret_versions.notes, secret_versions.expires_at,
           secret_versions.reason, secret_versions.created_at
    FROM secret_versions
    JOIN secrets ON secrets.id = secret_versions.secret_id
    WHERE secret_versions.user_id = ?
    ORDER BY secret_versions.secret_id, secret_versions.version_number
  `).all(req.user.id);

  const auditLogs = db.prepare(`
    SELECT id, action, entity_type, entity_id, metadata, created_at
    FROM audit_logs
    WHERE user_id = ?
    ORDER BY id
  `).all(req.user.id);

  const keyEnvelope = db.prepare(`
    SELECT vault_key_salt AS salt, encrypted_vault_key AS encryptedVaultKey
    FROM users
    WHERE id = ?
  `).get(req.user.id);

  logAudit(req.user.id, "exported", "vault", null, {
    projects: projects.length,
    secrets: secrets.length,
    secretVersions: secretVersions.length
  });

  res.json({
    export: {
      schema: "developer-secret-vault.export.v2",
      exportedAt: new Date().toISOString(),
      user: { email: req.user.email },
      keyEnvelope,
      projects,
      secrets,
      secretVersions,
      auditLogs
    }
  });
});

function requireImportArray(value, field, maximum) {
  if (!Array.isArray(value) || value.length > maximum) {
    throw new Error(`${field} must be an array with at most ${maximum} entries`);
  }
  return value;
}

function importText(value, field, maximum, { required = false } = {}) {
  if (typeof value !== "string" || value.length > maximum || (required && !value.trim())) {
    throw new Error(`${field} is invalid`);
  }
  return value.trim();
}

app.post("/api/import", requireAuth, async (req, res) => {
  let vaultKey;
  try {
    vaultKey = await verifyPasswordAndGetVaultKey(req.user.id, req.body.password || "");
  } catch {
    return res.status(401).json({ error: "Password check failed" });
  }

  try {
    const payload = req.body.export;
    if (!payload || payload.schema !== "developer-secret-vault.export.v2") {
      return res.status(400).json({
        error: "Unsupported export. Create a new v2 export before importing."
      });
    }
    if (!payload.keyEnvelope?.salt || !payload.keyEnvelope?.encryptedVaultKey) {
      return res.status(400).json({ error: "Export key envelope is missing" });
    }

    let sourceVaultKey;
    try {
      sourceVaultKey = unwrapVaultKey(
        req.body.exportPassword || req.body.password || "",
        payload.keyEnvelope.salt,
        payload.keyEnvelope.encryptedVaultKey
      );
    } catch {
      return res.status(400).json({
        error: "This export was created with a different master password"
      });
    }

    const projects = requireImportArray(payload.projects, "projects", 1000);
    const secrets = requireImportArray(payload.secrets, "secrets", 5000);
    const versions = requireImportArray(payload.secretVersions, "secretVersions", 25000);
    const sourceProjects = new Map();
    const decodedSecrets = [];
    const decodedVersions = [];

    for (const project of projects) {
      const name = importText(project.name, "project name", 120, { required: true });
      if (sourceProjects.has(project.id)) throw new Error("Export contains duplicate project ids");
      sourceProjects.set(project.id, {
        name,
        description: importText(project.description || "", "project description", 2000)
      });
    }

    const sourceSecrets = new Set();
    for (const secret of secrets) {
      const project = sourceProjects.get(secret.project_id);
      if (!project || sourceSecrets.has(secret.id)) throw new Error("Export contains invalid secret references");
      sourceSecrets.add(secret.id);
      const value = decryptJson(secret.encrypted_value, sourceVaultKey);
      if (typeof value !== "string") throw new Error("Export contains an invalid encrypted secret");
      decodedSecrets.push({
        sourceId: secret.id,
        projectName: project.name,
        name: importText(secret.name, "secret name", 160, { required: true }),
        environment: importText(secret.environment, "secret environment", 80, { required: true }),
        value,
        notes: importText(secret.notes || "", "secret notes", 4000),
        expiresAt: secret.expires_at == null ? null : importText(secret.expires_at, "secret expiry", 80)
      });
    }

    for (const version of versions) {
      if (!sourceSecrets.has(version.secret_id)) throw new Error("Export contains invalid version references");
      const value = decryptJson(version.encrypted_value, sourceVaultKey);
      if (typeof value !== "string") throw new Error("Export contains an invalid encrypted version");
      decodedVersions.push({
        sourceSecretId: version.secret_id,
        versionNumber: Number(version.version_number),
        name: importText(version.name, "version name", 160, { required: true }),
        environment: importText(version.environment, "version environment", 80, { required: true }),
        value,
        notes: importText(version.notes || "", "version notes", 4000),
        expiresAt: version.expires_at == null ? null : importText(version.expires_at, "version expiry", 80),
        reason: importText(version.reason || "Imported version", "version reason", 1000)
      });
      if (!Number.isInteger(Number(version.version_number)) || Number(version.version_number) < 1) {
        throw new Error("Export contains an invalid version number");
      }
    }

    if (req.body.confirm !== true) {
      const preview = {
        projects: [],
        secrets: [],
        summary: {
          projectsCreated: 0,
          projectsReused: 0,
          secretsImported: 0,
          secretsSkipped: 0,
          versionsImported: 0
        }
      };
      const targetProjects = new Map();
      const importableSecretIds = new Set();

      for (const project of sourceProjects.values()) {
        const target = db.prepare("SELECT id FROM projects WHERE user_id = ? AND name = ?")
          .get(req.user.id, project.name);
        targetProjects.set(project.name, target?.id || null);
        const action = target ? "reuse" : "create";
        preview.projects.push({ name: project.name, action });
        preview.summary[target ? "projectsReused" : "projectsCreated"] += 1;
      }

      for (const secret of decodedSecrets) {
        const projectId = targetProjects.get(secret.projectName);
        const existing = projectId
          ? db.prepare("SELECT id FROM secrets WHERE project_id = ? AND name = ? AND environment = ?")
              .get(projectId, secret.name, secret.environment)
          : null;
        const action = existing ? "skip" : "import";
        preview.secrets.push({
          project: secret.projectName,
          name: secret.name,
          environment: secret.environment,
          action
        });
        preview.summary[existing ? "secretsSkipped" : "secretsImported"] += 1;
        if (!existing) importableSecretIds.add(secret.sourceId);
      }

      preview.summary.versionsImported = decodedVersions.filter(
        (version) => importableSecretIds.has(version.sourceSecretId)
      ).length;
      return res.json({ preview });
    }

    const summary = { projectsCreated: 0, projectsReused: 0, secretsImported: 0, secretsSkipped: 0, versionsImported: 0 };
    const projectIds = new Map();
    const importedSecretIds = new Map();
    db.exec("BEGIN");
    try {
      for (const project of sourceProjects.values()) {
        let target = db.prepare("SELECT id FROM projects WHERE user_id = ? AND name = ?").get(req.user.id, project.name);
        if (target) {
          summary.projectsReused += 1;
        } else {
          const inserted = db.prepare("INSERT INTO projects (user_id, name, description) VALUES (?, ?, ?)")
            .run(req.user.id, project.name, project.description);
          target = { id: Number(inserted.lastInsertRowid) };
          summary.projectsCreated += 1;
        }
        projectIds.set(project.name, target.id);
      }

      for (const secret of decodedSecrets) {
        const projectId = projectIds.get(secret.projectName);
        const existing = db.prepare(`
          SELECT id FROM secrets WHERE project_id = ? AND name = ? AND environment = ?
        `).get(projectId, secret.name, secret.environment);
        if (existing) {
          summary.secretsSkipped += 1;
          continue;
        }
        const inserted = db.prepare(`
          INSERT INTO secrets (user_id, project_id, name, environment, encrypted_value, notes, expires_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(req.user.id, projectId, secret.name, secret.environment,
          encryptJson(secret.value, vaultKey), secret.notes, secret.expiresAt);
        importedSecretIds.set(secret.sourceId, Number(inserted.lastInsertRowid));
        summary.secretsImported += 1;
      }

      for (const version of decodedVersions) {
        const secretId = importedSecretIds.get(version.sourceSecretId);
        if (!secretId) continue;
        db.prepare(`
          INSERT INTO secret_versions (
            secret_id, user_id, version_number, name, environment,
            encrypted_value, notes, expires_at, reason
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(secretId, req.user.id, version.versionNumber, version.name, version.environment,
          encryptJson(version.value, vaultKey), version.notes, version.expiresAt, version.reason);
        summary.versionsImported += 1;
      }
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }

    logAudit(req.user.id, "imported", "vault", null, summary);
    res.json({ ok: true, summary });
  } catch (error) {
    res.status(400).json({ error: error.message || "Invalid export file" });
  }
});

app.get("/api/projects", requireAuth, (req, res) => {
  const projects = db
    .prepare("SELECT * FROM projects WHERE user_id = ? ORDER BY name")
    .all(req.user.id);
  res.json({ projects });
});

app.post("/api/projects", requireAuth, (req, res) => {
  const name = String(req.body.name || "").trim();
  const description = String(req.body.description || "").trim();
  if (!name) return res.status(400).json({ error: "Project name is required" });

  try {
    const result = db.prepare(`
      INSERT INTO projects (user_id, name, description)
      VALUES (?, ?, ?)
    `).run(req.user.id, name, description);
    logAudit(req.user.id, "created", "project", result.lastInsertRowid, { name });
    res.status(201).json({ project: { id: result.lastInsertRowid, name, description } });
  } catch (error) {
    res.status(409).json({ error: "Project already exists" });
  }
});

app.get("/api/secrets", requireAuth, (req, res) => {
  const secrets = db.prepare(`
    SELECT secrets.id, secrets.project_id, projects.name AS project_name, secrets.name,
           secrets.environment, secrets.notes, secrets.expires_at, secrets.updated_at, secrets.created_at
    FROM secrets
    JOIN projects ON projects.id = secrets.project_id
    WHERE secrets.user_id = ?
    ORDER BY projects.name, secrets.environment, secrets.name
  `).all(req.user.id);

  res.json({ secrets });
});

app.post("/api/secrets", requireAuth, async (req, res) => {
  const { projectId, name, environment, value, notes, expiresAt, password } = req.body;
  if (!projectId || !name || !environment || !value || !password) {
    return res.status(400).json({ error: "Project, name, environment, value, and password are required" });
  }

  const project = db
    .prepare("SELECT id FROM projects WHERE id = ? AND user_id = ?")
    .get(projectId, req.user.id);
  if (!project) return res.status(404).json({ error: "Project not found" });

  try {
    const vaultKey = await verifyPasswordAndGetVaultKey(req.user.id, password);
    const encryptedValue = encryptJson(String(value), vaultKey);
    const result = db.prepare(`
      INSERT INTO secrets (user_id, project_id, name, environment, encrypted_value, notes, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      req.user.id,
      projectId,
      String(name).trim(),
      String(environment).trim(),
      encryptedValue,
      String(notes || "").trim(),
      expiresAt || null
    );

    logAudit(req.user.id, "created", "secret", result.lastInsertRowid, { name, environment });
    res.status(201).json({ id: result.lastInsertRowid });
  } catch (error) {
    res.status(401).json({ error: "Password check failed" });
  }
});

app.post("/api/secrets/:id/reveal", requireAuth, async (req, res) => {
  const secret = getSecretForUser(req.params.id, req.user.id);
  if (!secret) return res.status(404).json({ error: "Secret not found" });

  try {
    const vaultKey = await verifyPasswordAndGetVaultKey(req.user.id, req.body.password || "");
    const value = decryptJson(secret.encrypted_value, vaultKey);
    logAudit(req.user.id, req.body.action === "copy" ? "copied" : "viewed", "secret", secret.id, {
      name: secret.name,
      environment: secret.environment
    });
    res.json({ value });
  } catch (error) {
    res.status(401).json({ error: "Password check failed" });
  }
});

app.put("/api/secrets/:id", requireAuth, async (req, res) => {
  const secret = getSecretForUser(req.params.id, req.user.id);
  if (!secret) return res.status(404).json({ error: "Secret not found" });

  const { name, environment, value, notes, expiresAt, password, reason } = req.body;
  if (!name || !environment || !value || !password) {
    return res.status(400).json({ error: "Name, environment, value, and password are required" });
  }

  let transactionStarted = false;
  try {
    const vaultKey = await verifyPasswordAndGetVaultKey(req.user.id, password);
    const encryptedValue = encryptJson(String(value), vaultKey);

    db.prepare("BEGIN").run();
    transactionStarted = true;
    saveSecretVersion(secret, reason || "Manual edit");
    db.prepare(`
      UPDATE secrets
      SET name = ?, environment = ?, encrypted_value = ?, notes = ?,
          expires_at = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND user_id = ?
    `).run(
      String(name).trim(),
      String(environment).trim(),
      encryptedValue,
      String(notes || "").trim(),
      expiresAt || null,
      secret.id,
      req.user.id
    );
    db.prepare("COMMIT").run();
    transactionStarted = false;

    logAudit(req.user.id, "edited", "secret", secret.id, {
      previousName: secret.name,
      name,
      environment
    });
    res.json({ ok: true });
  } catch (error) {
    if (transactionStarted) db.prepare("ROLLBACK").run();
    if (String(error.message).includes("UNIQUE")) {
      return res.status(409).json({ error: "A secret with that project, name, and environment already exists" });
    }
    res.status(401).json({ error: "Password check failed" });
  }
});

app.get("/api/secrets/:id/versions", requireAuth, (req, res) => {
  const secret = getSecretForUser(req.params.id, req.user.id);
  if (!secret) return res.status(404).json({ error: "Secret not found" });

  const versions = db.prepare(`
    SELECT id, secret_id, version_number, name, environment, notes, expires_at, reason, created_at
    FROM secret_versions
    WHERE secret_id = ? AND user_id = ?
    ORDER BY version_number DESC
  `).all(secret.id, req.user.id);

  res.json({ versions });
});

app.post("/api/secrets/:id/versions/:versionId/reveal", requireAuth, async (req, res) => {
  const secret = getSecretForUser(req.params.id, req.user.id);
  if (!secret) return res.status(404).json({ error: "Secret not found" });

  const version = db
    .prepare("SELECT * FROM secret_versions WHERE id = ? AND secret_id = ? AND user_id = ?")
    .get(req.params.versionId, secret.id, req.user.id);
  if (!version) return res.status(404).json({ error: "Version not found" });

  try {
    const vaultKey = await verifyPasswordAndGetVaultKey(req.user.id, req.body.password || "");
    const value = decryptJson(version.encrypted_value, vaultKey);
    logAudit(req.user.id, "viewed_version", "secret", secret.id, {
      version: version.version_number,
      name: version.name,
      environment: version.environment
    });
    res.json({ value });
  } catch (error) {
    res.status(401).json({ error: "Password check failed" });
  }
});

app.post("/api/secrets/:id/versions/:versionId/restore", requireAuth, async (req, res) => {
  const secret = getSecretForUser(req.params.id, req.user.id);
  if (!secret) return res.status(404).json({ error: "Secret not found" });

  const version = db
    .prepare("SELECT * FROM secret_versions WHERE id = ? AND secret_id = ? AND user_id = ?")
    .get(req.params.versionId, secret.id, req.user.id);
  if (!version) return res.status(404).json({ error: "Version not found" });

  let transactionStarted = false;
  try {
    await verifyPasswordAndGetVaultKey(req.user.id, req.body.password || "");

    db.prepare("BEGIN").run();
    transactionStarted = true;
    saveSecretVersion(secret, `Before restore to v${version.version_number}`);
    db.prepare(`
      UPDATE secrets
      SET name = ?, environment = ?, encrypted_value = ?, notes = ?,
          expires_at = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND user_id = ?
    `).run(
      version.name,
      version.environment,
      version.encrypted_value,
      version.notes,
      version.expires_at,
      secret.id,
      req.user.id
    );
    db.prepare("COMMIT").run();
    transactionStarted = false;

    logAudit(req.user.id, "restored_version", "secret", secret.id, {
      restoredVersion: version.version_number,
      name: version.name,
      environment: version.environment
    });
    res.json({ ok: true });
  } catch (error) {
    if (transactionStarted) db.prepare("ROLLBACK").run();
    if (String(error.message).includes("UNIQUE")) {
      return res.status(409).json({ error: "Restoring would conflict with an existing secret" });
    }
    res.status(401).json({ error: "Password check failed" });
  }
});

app.delete("/api/secrets/:id", requireAuth, (req, res) => {
  const secret = getSecretForUser(req.params.id, req.user.id);
  if (!secret) return res.status(404).json({ error: "Secret not found" });

  db.prepare("DELETE FROM secrets WHERE id = ? AND user_id = ?").run(secret.id, req.user.id);
  logAudit(req.user.id, "deleted", "secret", secret.id, {
    name: secret.name,
    environment: secret.environment
  });
  res.json({ ok: true });
});

app.get("/api/audit-logs", requireAuth, (req, res) => {
  const logs = db.prepare(`
    SELECT * FROM audit_logs
    WHERE user_id = ?
    ORDER BY created_at DESC
    LIMIT 100
  `).all(req.user.id);
  res.json({ logs });
});

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  app.listen(PORT, () => {
    console.log(`API listening on http://localhost:${PORT}`);
  });
}
