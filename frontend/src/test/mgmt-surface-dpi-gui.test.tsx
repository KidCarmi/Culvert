// ADR-0066 Management Surface Contract, product contract MGT-001 — GUI proof
// for the customer_managed capability proxy.security.dpi_patterns.
//
// The control bound with data-capability="proxy.security.dpi_patterns" must
// send exactly the request the Go harness proves end to end
// (mgmt_surface_bindings_test.go row "proxy.security.dpi_patterns": POST
// /api/dpi with {"pattern": <value>} is applied, persisted, audited and
// converged to the data plane). Together the two prove GUI → API → engine.
import { StrictMode, act } from "react";
import { createRoot } from "react-dom/client";
import type { Root } from "react-dom/client";
import { QueryClientProvider, QueryClient } from "@tanstack/react-query";
import { RouterProvider, createMemoryRouter } from "react-router";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AuthMachine } from "../auth/machine";
import { AuthProvider } from "../auth/AuthProvider";
import { ContentSecurityPage } from "../features/security/ContentSecurityPage";

const CAPABILITY = "proxy.security.dpi_patterns";
// The first Valid probe value of the Go binding row.
const PROBE = "mgt001-dpi-alpha";

function okJSON(body: unknown, status = 200): Promise<Response> {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    }),
  );
}

let container: HTMLDivElement;
let root: Root;
let mutations: Array<{ method: string; url: string; body: unknown }>;

beforeEach(() => {
  container = document.createElement("div");
  document.body.appendChild(container);
  Element.prototype.scrollIntoView = vi.fn();
  mutations = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: unknown, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      if (method !== "GET") {
        const body: unknown =
          typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
        mutations.push({ method, url, body });
        return okJSON({ added: 1 });
      }
      if (url.includes("/api/security-scan/status"))
        return okJSON({
          enabled: true,
          scan_svc_mode: "local",
          clamav_status: "disabled",
          yara_rules: 0,
          yara_enabled: false,
          threat_feed_entries: 0,
          threat_feed_last_sync: "2026-08-29T10:00:00Z",
          threat_feed_last_success: "2026-08-29T10:00:00Z",
          threat_feed_interval: "1h0m0s",
          threat_feed_sync_ok: true,
          cache_size: 0,
          cache_hits: 0,
          cache_misses: 0,
        });
      if (url.includes("/api/security-scan/svc"))
        return okJSON({ remote_enabled: false, remote_url: "" });
      if (url.includes("/api/security-scan/cache"))
        return okJSON({
          enabled: true,
          cache_hits: 0,
          cache_misses: 0,
          cache_size: 0,
        });
      if (url.includes("/api/security-scan/feeds/domain-allowlist"))
        return okJSON({ domains: [], revision: "alrev1", editable: true });
      if (url.includes("/api/security-scan/yara/settings"))
        return okJSON({
          enabled: false,
          timeout_secs: 5,
          max_inflight: 32,
          on_timeout: "fail_closed",
          on_saturation: "fail_closed",
          alert_degraded: true,
          revision: "ysrev1",
        });
      if (url.includes("/api/security-scan/yara/rules"))
        return okJSON({
          directory: "/data/yara",
          files: [],
          file_rules: {},
          rules: [],
          warnings: [],
          count: 0,
        });
      if (url.includes("/api/security-scan/exclusions"))
        return okJSON({ hashes: [], hosts: [], revision: "exrev1" });
      if (url.includes("/api/dpi/bypass"))
        return okJSON({ hosts: [], revision: "bprev1" });
      if (url.includes("/api/dpi"))
        return okJSON({
          patterns: [],
          count: 0,
          blocked_total: 0,
          editable: true,
        });
      return Promise.reject(new TypeError(`unexpected ${method} ${url}`));
    }),
  );
});

afterEach(() => {
  act(() => {
    root.unmount();
  });
  container.remove();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function flushUntil(cond: () => void): Promise<void> {
  await vi.waitFor(async () => {
    await act(async () => {
      await new Promise((r) => {
        setTimeout(r, 0);
      });
    });
    cond();
  });
}

async function mountAsOperator(): Promise<void> {
  const router = createMemoryRouter(
    [{ path: "/security/content-security", element: <ContentSecurityPage /> }],
    { initialEntries: ["/security/content-security"] },
  );
  const qc = new QueryClient();
  const machine = new AuthMachine(qc, {
    getSetupStatus: () =>
      Promise.resolve({
        needsSetup: false,
        tlsFallback: false,
        tlsFallbackReason: "",
      }),
    getAuthStatus: () =>
      Promise.resolve({
        loggedIn: true,
        user: "operator-user",
        role: "operator",
        bootstrap: false,
        tlsFallback: false,
        tlsFallbackReason: "",
      }),
    postLogout: () => Promise.resolve({ ok: true }),
  });
  await machine.boot();
  act(() => {
    root = createRoot(container);
    root.render(
      <StrictMode>
        <QueryClientProvider client={qc}>
          <AuthProvider machine={machine}>
            <RouterProvider router={router} />
          </AuthProvider>
        </QueryClientProvider>
      </StrictMode>,
    );
  });
  await flushUntil(() => {
    expect(container.textContent).toContain("Scan engine");
  });
  const tab = Array.from(container.querySelectorAll("button")).find(
    (b) => b.textContent === "DPI",
  );
  if (tab === undefined) throw new Error("DPI tab not found");
  act(() => {
    tab.click();
  });
  await flushUntil(() => {
    expect(container.textContent).toContain("Signature patterns");
  });
}

it("MGT-001 gui: the proxy.security.dpi_patterns control sends POST /api/dpi with the pattern", async () => {
  await mountAsOperator();
  const controls = container.querySelectorAll<HTMLButtonElement>(
    `[data-capability="${CAPABILITY}"]`,
  );
  expect(controls).toHaveLength(1);
  const control = controls[0];
  if (control === undefined) throw new Error("bound control not found");
  const input = Array.from(container.querySelectorAll("input")).find(
    (i) => i.type === "text",
  );
  if (input === undefined) throw new Error("pattern input not found");
  act(() => {
    const proto = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      "value",
    );
    proto?.set?.call(input, PROBE);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  expect(control.disabled).toBe(false);
  act(() => {
    control.click();
  });
  await flushUntil(() => {
    expect(mutations).toHaveLength(1);
  });
  expect(mutations[0]).toEqual({
    method: "POST",
    url: "/api/dpi",
    body: { pattern: PROBE },
  });
});
