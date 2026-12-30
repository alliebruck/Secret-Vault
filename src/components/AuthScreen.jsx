import React, { useState } from "react";
import { Lock, ShieldCheck } from "lucide-react";
import { api } from "../api.js";

export function AuthScreen({ onAuthed }) {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaToken, setMfaToken] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);

  async function submit(event) {
    event.preventDefault();
    if (pending) return;
    setPending(true);
    setError("");
    try {
      const data = mfaRequired
        ? await api("/auth/mfa", { method: "POST", body: { email, password, token: mfaToken } })
        : await api(`/auth/${mode}`, { method: "POST", body: { email, password } });
      if (data.mfaRequired) {
        setMfaRequired(true);
        return;
      }
      onAuthed(data.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setPending(false);
    }
  }

  function changeMode(nextMode) {
    setMode(nextMode);
    setMfaRequired(false);
    setMfaToken("");
    setError("");
  }

  return (
    <main className="auth-shell">
      <section className="auth-panel">
        <div className="brand-row">
          <span className="brand-mark"><ShieldCheck size={24} /></span>
          <div>
            <strong>Secret Vault</strong>
          </div>
        </div>

        <div className="segmented" role="group" aria-label="Account access">
          {["login", "register"].map(option => (
            <button key={option} type="button" disabled={pending} aria-pressed={mode === option}
              className={mode === option ? "active" : ""} onClick={() => changeMode(option)}>
              {option === "login" ? "Login" : "Register"}
            </button>
          ))}
        </div>

        <h1>{mfaRequired ? "Verify your identity" : mode === "login" ? "Unlock your vault" : "Create your vault"}</h1>
        <form onSubmit={submit} className="stack" aria-busy={pending}>
          <label>
            Email
            <input type="email" autoComplete="username" readOnly={pending || mfaRequired} value={email} onChange={(event) => setEmail(event.target.value)} required />
          </label>
          <label>
            Master password
            <input
              type="password"
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              readOnly={pending || mfaRequired}
              aria-describedby={mode === "register" ? "password-hint" : undefined}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              minLength={10}
              required
            />
          </label>
          {mode === "register" && <p id="password-hint">Use at least 10 characters. Keep this password safe. You’ll need it to decrypt your secrets.</p>}
          {mfaRequired && (
            <label>
              Authenticator or recovery code
              <input
                inputMode="text"
                autoFocus
                readOnly={pending}
                autoComplete="one-time-code"
                value={mfaToken}
                onChange={(event) => setMfaToken(event.target.value)}
                required
              />
            </label>
          )}
          {error && <p role="alert" className="error">{error}</p>}
          <button className="primary" disabled={pending} type="submit">
            <Lock size={18} />
            {pending ? "Please wait…" : mfaRequired ? "Verify code" : mode === "login" ? "Unlock vault" : "Create vault"}
          </button>
          {mfaRequired && <button type="button" className="ghost" disabled={pending} onClick={() => changeMode("login")}>Back to login</button>}
        </form>
      </section>
    </main>
  );
}
