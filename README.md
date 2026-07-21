# Developer Secret Vault

Developer Secret Vault is a full-stack security portfolio project for storing and using development secrets without persisting plaintext values. It combines envelope encryption, Argon2id authentication, optional TOTP MFA, encrypted version history, portable backup recovery, audit logging, and a CLI for injecting secrets into local commands.

The current application is a per-user vault intended for local demonstration and learning. It is not production secrets infrastructure or a replacement for a managed secrets platform.

![Vault dashboard with projects, filters, secrets, and audit log](docs/screenshots/dashboard.png)

## Project Highlights

- **Envelope encryption:** every user receives a random vault key, which is wrapped using a key derived from their master password.
- **Protected secret lifecycle:** secret creation, reveal, editing, version restoration, export, and import require master-password verification.
- **Account security:** authentication uses Argon2id password hashes, HTTP-only sessions, optional TOTP MFA, and one-time recovery codes.
- **Encrypted recovery:** portable v2 backups provide a read-only change preview, then restore secrets and version history without storing plaintext in the export file.
- **Developer workflow:** the `vaultx` CLI lists and retrieves secrets or injects them into a child process as environment variables.
- **Security visibility:** sensitive operations are recorded in a user-scoped audit log, and rotation dates surface secrets needing attention.
- **Automated verification:** 14 backend tests cover core encryption, authorization, MFA, session, export, import, and tamper-rejection paths.

## Why I Built This

The project explores the security decisions behind a developer secrets manager rather than treating encryption as a single database field. It demonstrates key derivation and wrapping, authenticated encryption, authorization boundaries, step-up password checks, MFA recovery, encrypted history, portable recovery, auditability, and safe CLI usage in one end-to-end application.

## Tech Stack

- React 19 and Vite
- Express 5 and Node.js
- SQLite via `node:sqlite`
- Argon2id password hashing
- AES-256-GCM authenticated encryption
- TOTP MFA via `otplib`
- Node.js CLI
- Docker Compose

## Architecture

The React client and `vaultx` CLI communicate with an Express API. The API owns authentication, authorization, encryption, and SQLite access; clients never receive the user's raw vault key. Browser sessions use HTTP-only cookies, while the CLI uses a locally stored bearer token and requests the master password only when an operation must decrypt data.

![Developer Secret Vault architecture showing browser and CLI access through the Express API to authentication, encryption, key wrapping, and SQLite storage](docs/screenshots/architecture.png)

## Security Model

- Passwords are hashed with Argon2id before storage.
- Each user receives a cryptographically random vault key.
- A password-derived key encrypts the vault key.
- AES-256-GCM encrypts current secret values and previous versions before database storage.
- Sensitive secret operations require master-password re-entry.
- Optional TOTP MFA protects login and includes hashed, one-time recovery codes.
- Secret, project, version, export, import, and audit operations are scoped to the authenticated user.
- Reveal, copy, create, edit, delete, version reveal, restore, export, and import actions are audited.
- Browser sessions use HTTP-only cookies; CLI sessions use hashed bearer tokens.
- The CLI stores its token in `~/.vaultx/config.json` and never stores the master password.

For assumptions, attack surfaces, mitigations, and future hardening work, see the [threat model](./THREAT_MODULE.md).

## Run Locally

### Prerequisites

- Node.js 24 recommended
- npm

Install dependencies and start the API and web client:

```bash
npm install
npm run dev
```

Open `http://localhost:5173`. The API runs at `http://localhost:4000`. If port 5173 is occupied, Vite may select another port and print it in the terminal.

Run the automated tests and production build:

```bash
npm test
npm run build
```

## Run With Docker

With Docker Desktop or Docker Engine and Compose installed:

```bash
docker compose up --build
```

Open `http://localhost:5173`. The API is exposed at `http://localhost:4000`, and SQLite data persists in `./data` on the host.

Stop the application with `Ctrl+C`, then remove the containers with:

```bash
docker compose down
```

## CLI Usage

The repository includes a local CLI named `vaultx`.

```bash
# Authenticate and inspect the active account
npm run vaultx -- login
npm run vaultx -- whoami

# List or retrieve secrets
npm run vaultx -- list
npm run vaultx -- list --project billing-api --env dev
npm run vaultx -- get STRIPE_SECRET_KEY --project billing-api --env dev

# Inject matching secrets into a child process
npm run vaultx -- run --project billing-api --env dev -- npm start

# Revoke the server session and remove the local token
npm run vaultx -- logout
```

For example:

```bash
npm run vaultx -- run --project billing-api --env dev -- node -e "console.log(process.env.STRIPE_SECRET_KEY)"
```

## Test the Complete Workflow

1. Register or log in.
2. Create a project and add a secret with an environment and expiration date.
3. Re-enter the master password to save, reveal, and copy the secret.
4. Edit its value, then reveal and restore an entry from encrypted version history.
5. Confirm the sensitive actions appear in the audit log.
6. Optionally enable TOTP MFA, save the recovery codes, and test an MFA-protected login.
7. Under Account security, download a v2 encrypted export.
8. Create or log into a second account and select **Restore from encrypted export**.
9. Enter the second account's password as **Password for this account** and the exporting account's password as **Password used when backup was created**.
10. Review the create, reuse, import, skip, and version counts, then explicitly confirm the restore.
11. Confirm that the project, current secret, and version history were restored.
12. Preview the same file again and confirm that the existing secret would be skipped rather than overwritten.
13. Use the CLI to list, retrieve, and inject the restored secret.

Only v2 exports support portable recovery. Export files remain sensitive because their password-wrapped key can be attacked offline; use a strong master password and store backups securely.

## Encryption and Recovery Flow

1. Registration creates a random vault key for the user.
2. A password-derived key encrypts that vault key.
3. Master-password verification unwraps the vault key for sensitive operations.
4. AES-256-GCM encrypts secret values before SQLite storage.
5. A v2 export contains ciphertext and the source password-wrapped vault key, never plaintext secret values.
6. Import unwraps the source key with the backup password, decrypts values in server memory, and re-encrypts them with the destination account's vault key.
7. Projects are merged by name; matching secrets are kept and skipped instead of overwritten.

## Known Limitations

- This is a portfolio application and has not been production hardened or independently audited.
- The current design is per-user; team workspaces, sharing, and RBAC are not implemented.
- Local development uses HTTP and there is no hosted production deployment.
- SQLite uses Node's experimental `node:sqlite` interface in this version.
- Secret metadata, TOTP secrets, and some operational records are not separately encrypted.
- CLI token rotation and broader frontend and CLI test coverage are not implemented.
- Backup import merges projects by name and skips matching secrets; it does not offer overwrite or interactive conflict resolution.

## Roadmap

- Regenerate MFA recovery codes without disabling MFA
- Expand authorization, frontend, and CLI test coverage
- Modularize the frontend and API route structure
- Add CI and production deployment guidance
- Add team workspaces and role-based access control
- Add CLI token rotation
- Evaluate PostgreSQL support

## Screenshots

### Login and MFA

![Login screen for Developer Secret Vault](docs/screenshots/login.png)

### Add an Encrypted Secret

![Add encrypted secret form with project, environment, rotation, and password fields](docs/screenshots/secret-form.png)

### Encrypted Version History

![Secret version history with restore controls and audit trail](docs/screenshots/version-history.png)

### CLI

![CLI listing secrets and injecting a secret into a local command](docs/screenshots/cli.png)
