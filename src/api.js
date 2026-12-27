const API_URL = import.meta.env?.VITE_API_URL || "http://localhost:4000/api";

export async function api(path, options = {}) {
  const { body, headers, ...requestOptions } = options;
  const response = await fetch(`${API_URL}${path}`, {
    credentials: "include",
    ...requestOptions,
    headers: { "Content-Type": "application/json", ...(headers || {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Request failed");
  return data;
}
