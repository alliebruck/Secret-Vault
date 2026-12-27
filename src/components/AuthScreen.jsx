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

  async function submit(event) {
    event.preventDefault();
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
            <h1>Developer Secret Vault</h1>
            <p>Encrypted project secrets with audit visibility.</p>
          </div>
        </div>

        <div className="segmented">
          <button type="button" className={mode === "login" ? "active" : ""} onClick={() => changeMode("login")}>Login</button>
          <button type="button" className={mode === "register" ? "active" : ""} onClick={() => changeMode("register")}>Register</button>
        </div>

        <form onSubmit={submit} className="stack">
          <label>
            Email
            <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
          </label>
          <label>
            Master password
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              minLength={10}
              required
            />
          </label>
          {mfaRequired && (
            <label>
              Authenticator or recovery code
              <input
                inputMode="text"
                autoComplete="one-time-code"
                value={mfaToken}
                onChange={(event) => setMfaToken(event.target.value)}
                required
              />
            </label>
          )}
          {error && <p className="error">{error}</p>}
          <button className="primary" type="submit">
            <Lock size={18} />
            {mfaRequired ? "Verify code" : mode === "login" ? "Unlock vault" : "Create vault"}
          </button>
        </form>
      </section>
    </main>
  );
}
