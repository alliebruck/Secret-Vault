import React from "react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import { VaultScreen } from "../App.jsx";
import { api } from "../api.js";

vi.mock("../api.js", () => ({ api: vi.fn() }));

const data = {
  "/projects": { projects: [{ id: 1, name: "web" }] },
  "/audit-logs": { logs: [] },
  "/secrets": { secrets: [{
    id: 1, name: "WEB_KEY", project_id: 1, project_name: "web",
    environment: "dev", expires_at: "2020-01-01", notes: ""
  }] }
};

beforeEach(() => {
  api.mockReset().mockImplementation(async path => data[path]);
});

test("project navigation and the project filter stay in sync", async () => {
  const user = userEvent.setup();
  render(<VaultScreen user={{ email: "test@example.com" }} />);
  const web = await screen.findByRole("button", { name: "web" });
  await user.click(web);
  expect(screen.getByLabelText("Project")).toHaveValue("1");
  await user.selectOptions(screen.getByLabelText("Project"), "all");
  expect(web).toHaveAttribute("aria-pressed", "false");
});

test("copy keeps the value hidden and collapsing clears the password", async () => {
  const user = userEvent.setup();
  api.mockImplementation(async path => path === "/secrets/1/reveal" ? { value: "demo-value" } : data[path]);
  render(<VaultScreen user={{ email: "test@example.com" }} />);
  const row = await screen.findByRole("button", { name: /WEB_KEY/ });
  await user.click(row);
  await user.type(screen.getByLabelText("Master password for WEB_KEY"), "example");
  await user.click(screen.getByRole("button", { name: "Copy" }));
  await screen.findByText("Copied WEB_KEY");
  expect(await navigator.clipboard.readText()).toBe("demo-value");
  expect(screen.queryByText("demo-value")).not.toBeInTheDocument();
  await user.click(row);
  await user.click(row);
  expect(screen.getByLabelText("Master password for WEB_KEY")).toHaveValue("");
});

test("the dashboard remembers dark mode after reopening", async () => {
  const user = userEvent.setup();
  const dashboard = <VaultScreen user={{ email: "test@example.com" }} />;
  const first = render(dashboard);
  await user.click(screen.getByRole("button", { name: "Dark mode" }));
  first.unmount();
  render(dashboard);
  await screen.findByText("WEB_KEY");
  expect(screen.getByRole("main")).toHaveAttribute("data-theme", "dark");
  localStorage.removeItem("vault-theme");
});

test("failed loads offer a retry instead of showing an empty vault", async () => {
  const user = userEvent.setup();
  api.mockRejectedValueOnce(new Error("Unavailable"));
  render(<VaultScreen user={{ email: "test@example.com" }} />);
  expect(screen.getByText("Refreshing vault…")).toBeVisible();
  expect(await screen.findByRole("alert")).toHaveTextContent("Couldn’t refresh");
  expect(screen.queryByText("No secrets yet.")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("WEB_KEY")).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

test("project view isolates totals, rotation, activity and new secrets", async () => {
  const user = userEvent.setup();
  const fixture = {
    "/projects": { projects: [{ id: 1, name: "web" }, { id: 2, name: "payments", description: "Invoices" }] },
    "/secrets": { secrets: [...data["/secrets"].secrets,
      { id: 2, name: "BILLING", project_id: 2, project_name: "payments", environment: "prod" }] },
    "/audit-logs": { logs: [
      { id: 1, entity_type: "secret", entity_id: 1, action: "edited" },
      { id: 2, entity_type: "secret", entity_id: 2, action: "created" }
    ] }
  };
  api.mockImplementation(async path => fixture[path]);
  render(<VaultScreen user={{ email: "test@example.com" }} />);
  await user.click(await screen.findByRole("button", { name: "payments" }));
  expect(screen.getByRole("heading", { name: "Secrets" })).toBeVisible();
  expect(screen.getByText("prod", { selector: "span" })).toBeVisible();
  expect(screen.getByText("1 secret · 1 recent audit event")).toBeVisible();
  expect(screen.queryByText("WEB_KEY")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Rotation summary")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Audit log" }));
  expect(screen.getByText("created")).toBeVisible();
  expect(screen.queryByText("edited")).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Close" }));
  await user.click(screen.getByRole("button", { name: "Add secret" }));
  expect(screen.getByRole("dialog").querySelector("select")).toHaveValue("2");
  await user.click(screen.getByRole("button", { name: "Close" }));
  await user.click(screen.getByRole("button", { name: "All projects" }));
  expect(screen.getByText("payments / prod")).toBeVisible();
  expect(screen.getByText("WEB_KEY")).toBeVisible();
  expect(screen.getByText("BILLING")).toBeVisible();
});

test("clearing filters keeps the current project", async () => {
  const user = userEvent.setup();
  render(<VaultScreen user={{ email: "test@example.com" }} />);
  await screen.findByText("WEB_KEY");
  const search = screen.getByRole("searchbox", { name: "Search secrets" });
  await user.selectOptions(screen.getByLabelText("Project"), "1");
  await user.type(search, "missing");
  await user.selectOptions(screen.getByLabelText("Environment"), "prod");
  await user.selectOptions(screen.getByLabelText("Rotation status"), "due-soon");
  expect(screen.getByText("No matching secrets.")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Clear filters" }));
  expect(search).toHaveValue("");
  expect(screen.getByLabelText("Project")).toHaveValue("1");
  expect(screen.getByLabelText("Environment")).toHaveValue("all");
  expect(screen.getByLabelText("Rotation status")).toHaveValue("all");
  expect(screen.getByText("WEB_KEY")).toBeVisible();
});
