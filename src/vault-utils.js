const ROTATION_SOON_DAYS = 14;
const SECRET_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+=!@#$%^&*";

export function generateSecret(length = 40) {
  const bytes = new Uint32Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => SECRET_CHARACTERS[byte % SECRET_CHARACTERS.length]).join("");
}

export function parseRotationDate(value) {
  if (!value) return null;
  return new Date(`${value}T00:00:00`);
}

export function getRotationStatus(secret, today = new Date()) {
  const rotationDate = parseRotationDate(secret.expires_at);
  if (!rotationDate) {
    return { key: "no-expiry", label: "no expiry", daysUntil: null };
  }

  const startOfToday = new Date(today);
  startOfToday.setHours(0, 0, 0, 0);
  const daysUntil = Math.ceil((rotationDate - startOfToday) / 86400000);

  if (daysUntil < 0) {
    return { key: "overdue", label: "rotation due", daysUntil };
  }
  if (daysUntil <= ROTATION_SOON_DAYS) {
    return { key: "due-soon", label: daysUntil === 0 ? "due today" : `due in ${daysUntil}d`, daysUntil };
  }
  return { key: "scheduled", label: secret.expires_at, daysUntil };
}
