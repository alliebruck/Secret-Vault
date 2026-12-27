import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, test, vi } from "vitest";
import { api } from "../api.js";
import { AuthScreen } from "./AuthScreen.jsx";

vi.mock("../api.js", () => ({
  api: vi.fn()
}));

const credentials = {
  email: "developer@example.com",
  password: "password123"
};

async function enterCredentials(user) {
  await user.type(screen.getByLabelText("Email"), credentials.email);
  await user.type(screen.getByLabelText("Master password"), credentials.password);
}

describe("AuthScreen", () => {
  beforeEach(() => {
    api.mockReset();
  });

  test("logs in with email and master password", async () => {
    const user = userEvent.setup();
    const onAuthed = vi.fn();
    const authenticatedUser = { id: 7, email: credentials.email };
    api.mockResolvedValue({ user: authenticatedUser });

    render(<AuthScreen onAuthed={onAuthed} />);
    await enterCredentials(user);
    await user.click(screen.getByRole("button", { name: "Unlock vault" }));

    expect(api).toHaveBeenCalledWith("/auth/login", {
      method: "POST",
      body: credentials
    });
    expect(onAuthed).toHaveBeenCalledWith(authenticatedUser);
  });

  test("switches to registration and creates an account", async () => {
    const user = userEvent.setup();
    const onAuthed = vi.fn();
    const authenticatedUser = { id: 8, email: credentials.email };
    api.mockResolvedValue({ user: authenticatedUser });

    render(<AuthScreen onAuthed={onAuthed} />);
    await user.click(screen.getByRole("button", { name: "Register" }));
    await enterCredentials(user);
    await user.click(screen.getByRole("button", { name: "Create vault" }));

    expect(api).toHaveBeenCalledWith("/auth/register", {
      method: "POST",
      body: credentials
    });
    expect(onAuthed).toHaveBeenCalledWith(authenticatedUser);
  });

  test("requests and verifies an MFA token", async () => {
    const user = userEvent.setup();
    const onAuthed = vi.fn();
    const authenticatedUser = { id: 9, email: credentials.email };
    api
      .mockResolvedValueOnce({ mfaRequired: true })
      .mockResolvedValueOnce({ user: authenticatedUser });

    render(<AuthScreen onAuthed={onAuthed} />);
    await enterCredentials(user);
    await user.click(screen.getByRole("button", { name: "Unlock vault" }));

    const tokenInput = await screen.findByLabelText("Authenticator or recovery code");
    expect(onAuthed).not.toHaveBeenCalled();

    await user.type(tokenInput, "123456");
    await user.click(screen.getByRole("button", { name: "Verify code" }));

    expect(api).toHaveBeenLastCalledWith("/auth/mfa", {
      method: "POST",
      body: { ...credentials, token: "123456" }
    });
    expect(onAuthed).toHaveBeenCalledWith(authenticatedUser);
  });

  test("shows API errors without authenticating", async () => {
    const user = userEvent.setup();
    const onAuthed = vi.fn();
    api.mockRejectedValue(new Error("Invalid credentials"));

    render(<AuthScreen onAuthed={onAuthed} />);
    await enterCredentials(user);
    await user.click(screen.getByRole("button", { name: "Unlock vault" }));

    expect(await screen.findByText("Invalid credentials")).toBeVisible();
    expect(onAuthed).not.toHaveBeenCalled();
  });
});
