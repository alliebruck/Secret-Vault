# Developer Secret Vault | Secure Secrets Management

[![CI](https://github.com/alliebruck/Secret-Vault/actions/workflows/ci.yml/badge.svg)](https://github.com/alliebruck/Secret-Vault/actions/workflows/ci.yml)
[![CodeQL](https://github.com/alliebruck/Secret-Vault/actions/workflows/codeql.yml/badge.svg)](https://github.com/alliebruck/Secret-Vault/actions/workflows/codeql.yml)
[![Container](https://github.com/alliebruck/Secret-Vault/actions/workflows/image.yml/badge.svg)](https://github.com/alliebruck/Secret-Vault/actions/workflows/image.yml)

![Authentication](https://img.shields.io/badge/Authentication-Argon2id-success)
![Encryption](https://img.shields.io/badge/Encryption-AES--256--GCM-blueviolet)
![MFA](https://img.shields.io/badge/MFA-TOTP-orange)
![Backend](https://img.shields.io/badge/Backend-Express-000000?logo=express)
![Frontend](https://img.shields.io/badge/Frontend-React-61DAFB?logo=react&logoColor=black)
![CLI](https://img.shields.io/badge/CLI-vaultx-green)

Developer Secret Vault is a full-stack security portfolio project that enables developers to securely store, organize, and use application secrets without persisting plaintext values. It combines envelope encryption, Argon2id authentication, optional TOTP MFA, encrypted version history, portable encrypted backups, audit logging, and a CLI for securely injecting secrets into local development workflows.

The project demonstrates secure authentication, authorization, encryption, key management, and developer tooling in a single end-to-end application.

> **Technical note:** This is a portfolio application intended to demonstrate secure software engineering practices. It is not a replacement for production secrets platforms such as HashiCorp Vault, AWS Secrets Manager, or Azure Key Vault.

---

## Screenshots

The dashboard shows which secrets are overdue or due soon across all projects. Select a project to narrow the list and rotation counts. The web screenshots use sample data.

![Vault dashboard showing three projects, five secrets and two rotation reminders](docs/screenshots/dashboard.png)

### Encrypted Version History

![Dark mode with the billing-api project selected and a previous version available to reveal or restore](docs/screenshots/version-history.png)

<details>
<summary>Sign in and add an encrypted secret</summary>

| Sign in | Add a secret |
| --- | --- |
| ![Sign-in screen with email and master password fields](docs/screenshots/login.png) | ![New secret form for billing-api with environment, rotation date and notes](docs/screenshots/secret-form.png) |

</details>

### CLI Secret Injection

![Using vaultx to inject secrets into a local process](docs/screenshots/cli.png)

---

## Key Features

- **Envelope encryption:** every user receives a randomly generated vault key wrapped using a password-derived encryption key.
- **Strong authentication:** Argon2id password hashing with optional TOTP multi-factor authentication and regenerable one-time recovery codes.
- **Protected secret lifecycle:** master-password verification for reveal, edit, restore, export, and import operations.
- **Encrypted version history:** previous secret values remain encrypted and can be restored safely.
- **Portable encrypted backups:** export and restore secrets without storing plaintext values.
- **Developer CLI:** securely retrieve or inject secrets into local processes as environment variables.
- **Audit logging:** sensitive operations are recorded in a user-scoped audit log.
- **Automated testing** covers 15 backend tests, six frontend helper tests and four authentication UI tests.

---

## System Architecture

![](docs/screenshots/architecture.png)

The React web client and the `vaultx` CLI communicate with an Express API responsible for authentication, authorization, encryption, and SQLite access. Clients never receive the user's raw vault key. Browser sessions use HTTP-only cookies, while the CLI authenticates with a locally stored bearer token and requests the master password only when a secret must be decrypted.

---

## My Contributions

Developer Secret Vault is a personal portfolio project that I designed and implemented.

Key contributions include:

- Designed an envelope encryption architecture using wrapped per-user vault keys
- Implemented Argon2id authentication with optional TOTP multi-factor authentication
- Built encrypted version history and portable encrypted backup/restore functionality
- Developed the `vaultx` Node.js CLI for secret retrieval and environment variable injection
- Implemented audit logging and step-up authentication for sensitive operations
- Wrote automated backend tests covering encryption, authorization, MFA, export/import, and tamper detection

---

## Technology Stack

| Area | Technologies |
| --- | --- |
| Frontend | React 19, Vite |
| Backend | Node.js, Express 5 |
| Database | SQLite (`node:sqlite`) |
| Authentication | Argon2id, Express Session |
| Encryption | AES-256-GCM Envelope Encryption |
| MFA | TOTP (`otplib`) |
| CLI | Node.js |
| Containerization | Docker Compose |
| Testing | Node.js test runner, Vitest, React Testing Library |

---

## Quick Start

### Prerequisites

- Node.js 24+
- npm

Install dependencies and start both the API and frontend:

```bash
npm install
npm run dev
```

Open:

```
http://localhost:5173
```

The API runs at:

```
http://localhost:4000
```

Run the automated tests:

```bash
npm test
```

Build for production:

```bash
npm run build
```

---

## Docker

```bash
docker compose up --build
```

Open:

```
http://localhost:5173
```

Stop the containers:

```bash
docker compose down
```

---

## CLI Usage

Authenticate:

```bash
npm run vaultx -- login
```

Replace the current CLI token without extending its expiration

```bash
npm run vaultx -- rotate
```

The old token stops working immediately. Other logins stay active. If the session has expired or the replacement cannot be saved, run `npm run vaultx -- login` again.

List secrets:

```bash
npm run vaultx -- list
```

Retrieve a secret:

```bash
npm run vaultx -- get STRIPE_SECRET_KEY --project billing-api --env dev
```

Inject secrets into a local process:

```bash
npm run vaultx -- run --project billing-api --env dev -- npm start
```

---

## Security Model

- Passwords are hashed using Argon2id.
- Each account receives a unique cryptographically random vault key.
- Vault keys are wrapped using password-derived encryption keys.
- Secret values and version history are encrypted using AES-256-GCM before database storage.
- Sensitive operations require master-password re-authentication.
- Optional TOTP MFA protects login.
- Regenerating recovery codes requires the account password and a current authenticator code, immediately invalidates old codes, and displays replacements only once.
- Browser sessions use HTTP-only cookies.
- CLI authentication uses hashed bearer tokens.
- Sensitive actions are recorded in an audit log.

For assumptions, attack surfaces, and future hardening work, see the [Threat Model](./THREAT_MODULE.md).

---

## Automated checks

Pull requests and pushes to `main` trigger three GitHub Actions workflows.

- **CI** installs locked dependencies with Node 24, runs both test suites and builds the frontend.
- **CodeQL** analyzes JavaScript and reports results in GitHub Code Scanning.
- **Container** builds the development image locally on the runner. Trivy fails the check for high or critical vulnerabilities with a known fix. The image is never published.

CodeQL and Container also run on Mondays. Dependabot checks npm packages, GitHub Actions and the Docker base image weekly.

## Roadmap

- Expand frontend and CLI test coverage
- Modularize frontend and API routes
- Add PostgreSQL support
- Add team workspaces and RBAC

---

## Known Limitations

- Portfolio application; not production hardened.
- Per-user design only (no collaboration or RBAC).
- Local HTTP development only.
- SQLite backend.
- No hosted deployment.
- Backup merge skips conflicting secrets rather than overwriting them.

---

## License

Provided for educational and portfolio purposes. No open-source license has been granted.
