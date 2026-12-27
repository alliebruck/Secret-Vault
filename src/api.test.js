import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { api } from "./api.js";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("frontend API client", () => {
  test("sends credentialed JSON requests and returns parsed data", async () => {
    let request;
    globalThis.fetch = async (url, options) => {
      request = { url, options };
      return new Response(JSON.stringify({ user: { id: 7 } }), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });
    };

    const result = await api("/auth/login", {
      method: "POST",
      headers: { "X-Request-ID": "request-1" },
      body: { email: "developer@example.com", password: "password123" }
    });

    assert.deepEqual(result, { user: { id: 7 } });
    assert.equal(request.url, "http://localhost:4000/api/auth/login");
    assert.equal(request.options.credentials, "include");
    assert.equal(request.options.method, "POST");
    assert.deepEqual(request.options.headers, {
      "Content-Type": "application/json",
      "X-Request-ID": "request-1"
    });
    assert.equal(request.options.body, JSON.stringify({
      email: "developer@example.com",
      password: "password123"
    }));
  });

  test("uses the API error message for failed requests", async () => {
    globalThis.fetch = async () => new Response(JSON.stringify({ error: "Invalid credentials" }), {
      status: 401,
      headers: { "Content-Type": "application/json" }
    });

    await assert.rejects(() => api("/auth/login"), /Invalid credentials/);
  });

  test("falls back to a generic error when the response is not JSON", async () => {
    globalThis.fetch = async () => new Response("Service unavailable", { status: 503 });

    await assert.rejects(() => api("/health"), /Request failed/);
  });
});
