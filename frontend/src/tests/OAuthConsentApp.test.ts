import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearMocks,
  jsonResponse,
  mockData,
  mockEndpoint,
  setupFetchMock,
  setupIndexedDBMock,
} from "./mocks.ts";

const requestUri = "urn:ietf:params:oauth:request_uri:test-consent";

let cleanupCurrentApp: (() => Promise<void>) | null = null;

function setLocation(pathname: string, search = ""): void {
  Object.defineProperty(window.location, "pathname", {
    value: pathname,
    writable: true,
    configurable: true,
  });
  Object.defineProperty(window.location, "search", {
    value: search,
    writable: true,
    configurable: true,
  });
}

async function mountApp() {
  const rtl = await import("@testing-library/svelte/pure");
  const router = await import("../lib/router.svelte.ts");
  const { default: App } = await import("../App.svelte");

  rtl.setup();
  cleanupCurrentApp = async () => {
    await rtl.act();
    rtl.cleanup();
  };

  const rendered = rtl.render(App);
  return {
    ...rendered,
    screen: rtl.screen,
    waitFor: rtl.waitFor,
    navigate: router.navigate,
    routes: router.routes,
  };
}

function mockConsent(): void {
  mockEndpoint(
    "/oauth/authorize/consent",
    () =>
      jsonResponse({
        request_uri: requestUri,
        client_id: "https://pds.ls/oauth-client-metadata.json",
        client_name: "PDSls",
        client_uri: "https://pds.ls",
        logo_uri: null,
        scopes: [{
          scope: "atproto",
          legacy: true,
          display: { resource: "atproto", name: "atproto", lines: [{ name: "atproto" }] },
          required: true,
          description: "AT Protocol baseline scope",
          display_name: "AT Protocol Access",
          granted: null,
          restricted: false,
        }],
        permission_sets: [],
        failed_sets: [],
        rejected_scopes: [],
        show_consent: true,
        did: "did:plc:test",
        handle: "test.example.com",
      }),
  );
}

describe("App route session restoration and locale handling", () => {
  beforeEach(() => {
    vi.resetModules();
    clearMocks();
    setupFetchMock();
    setupIndexedDBMock();
    localStorage.clear();
    sessionStorage.clear();
    document.documentElement.lang = "en";
    setLocation("/app/", "");
  });

  afterEach(async () => {
    vi.doUnmock("../locales/ja.json");
    if (cleanupCurrentApp) {
      await cleanupCurrentApp();
      cleanupCurrentApp = null;
    }
  });

  it("renders /oauth/consent with trailing slash and query without starting or blocking on session restore", async () => {
    let getSessionCalls = 0;
    localStorage.setItem(
      "tranquil_pds_session",
      JSON.stringify(mockData.session()),
    );
    mockEndpoint(
      "com.atproto.server.getSession",
      () => {
        getSessionCalls += 1;
        return new Promise(() => {});
      },
    );
    mockConsent();
    setLocation(
      "/app/oauth/consent/",
      `?request_uri=${encodeURIComponent(requestUri)}`,
    );

    const { container, screen, waitFor } = await mountApp();

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "PDSls" }))
        .toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Deny" })).toBeInTheDocument();
    });
    expect(container.querySelector(".loading")).not.toBeInTheDocument();
    expect(getSessionCalls).toBe(0);
  });

  it("applies stored session preferredLocale before mounting /oauth/consent without flashing English", async () => {
    let getSessionCalls = 0;
    localStorage.setItem(
      "tranquil_pds_session",
      JSON.stringify(mockData.session({ preferredLocale: "ja" })),
    );
    mockEndpoint(
      "com.atproto.server.getSession",
      () => {
        getSessionCalls += 1;
        return new Promise(() => {});
      },
    );
    mockConsent();
    setLocation(
      "/app/oauth/consent",
      `?request_uri=${encodeURIComponent(requestUri)}`,
    );

    const { screen, waitFor } = await mountApp();

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "PDSls" }))
        .toBeInTheDocument();
      expect(screen.getByRole("button", { name: "拒否" })).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "Deny" }))
      .not.toBeInTheDocument();
    expect(document.documentElement.lang).toBe("ja");
    expect(getSessionCalls).toBe(0);
  });

  it.each([
    {
      name: "/oauth/accounts",
      pathname: "/app/oauth/accounts",
      search: `?request_uri=${encodeURIComponent(requestUri)}`,
      setup: () => {
        mockEndpoint(
          "/oauth/authorize/accounts",
          () =>
            jsonResponse({
              accounts: [{
                did: "did:plc:test",
                handle: "test.example.com",
                email: "test@example.com",
              }],
            }),
        );
      },
      assertRendered: (screen: Awaited<ReturnType<typeof mountApp>>["screen"]) => {
        expect(screen.getByText("@test.example.com")).toBeInTheDocument();
      },
    },
    {
      name: "/oauth/error",
      pathname: "/app/oauth/error",
      search: "?error=access_denied&error_description=User%20denied",
      setup: () => {},
      assertRendered: (screen: Awaited<ReturnType<typeof mountApp>>["screen"]) => {
        expect(screen.getByText("access_denied")).toBeInTheDocument();
        expect(screen.getByText("User denied")).toBeInTheDocument();
      },
    },
    {
      name: "/oauth/2fa",
      pathname: "/app/oauth/2fa",
      search: `?request_uri=${encodeURIComponent(requestUri)}`,
      setup: () => {},
      assertRendered: (screen: Awaited<ReturnType<typeof mountApp>>["screen"]) => {
        expect(screen.getByRole("heading", { name: "Verification" }))
          .toBeInTheDocument();
        expect(screen.getByRole("button", { name: "Verify" }))
          .toBeInTheDocument();
      },
    },
    {
      name: "/oauth/totp",
      pathname: "/app/oauth/totp",
      search: `?request_uri=${encodeURIComponent(requestUri)}`,
      setup: () => {},
      assertRendered: (screen: Awaited<ReturnType<typeof mountApp>>["screen"]) => {
        expect(screen.getByRole("heading", { name: "Authenticator code" }))
          .toBeInTheDocument();
        expect(screen.getByRole("button", { name: "Verify" }))
          .toBeInTheDocument();
      },
    },
    {
      name: "/oauth/delegation",
      pathname: "/app/oauth/delegation",
      search: `?request_uri=${
        encodeURIComponent(requestUri)
      }&delegated_did=did:plc:test`,
      setup: () => {
        mockEndpoint(
          "com.atproto.repo.describeRepo",
          () => jsonResponse(mockData.describeRepo("did:plc:test")),
        );
      },
      assertRendered: (screen: Awaited<ReturnType<typeof mountApp>>["screen"]) => {
        expect(screen.getByRole("heading", { name: "Delegated Account" }))
          .toBeInTheDocument();
      },
    },
    {
      name: "/reset-password",
      pathname: "/app/reset-password",
      search: "",
      setup: () => {},
      assertRendered: (screen: Awaited<ReturnType<typeof mountApp>>["screen"]) => {
        expect(screen.getByRole("heading", { name: "Forgot Password" }))
          .toBeInTheDocument();
      },
    },
  ])(
    "renders sibling standalone route $name without blocking on session restoration",
    async ({ pathname, search, setup, assertRendered }) => {
      let getSessionCalls = 0;
      localStorage.setItem(
        "tranquil_pds_session",
        JSON.stringify(mockData.session()),
      );
      mockEndpoint(
        "com.atproto.server.getSession",
        () => {
          getSessionCalls += 1;
          return new Promise(() => {});
        },
      );
      setup();
      setLocation(pathname, search);

      const { container, screen, waitFor } = await mountApp();

      await waitFor(() => assertRendered(screen));
      expect(container.querySelector(".loading")).not.toBeInTheDocument();
      expect(getSessionCalls).toBe(0);
    },
  );

  it("keeps /dashboard blocked while session restoration is pending", async () => {
    let getSessionCalls = 0;
    localStorage.setItem(
      "tranquil_pds_session",
      JSON.stringify(mockData.session()),
    );
    mockEndpoint(
      "com.atproto.server.getSession",
      () => {
        getSessionCalls += 1;
        return new Promise(() => {});
      },
    );
    setLocation("/app/dashboard", "");

    const { container, screen, waitFor } = await mountApp();

    await waitFor(() => expect(getSessionCalls).toBe(1));
    expect(container.querySelector(".loading")).toBeInTheDocument();
    expect(screen.queryByText("Account manager")).not.toBeInTheDocument();
  });

  it("waits for session preferredLocale before mounting /dashboard so English never flashes", async () => {
    let resolveSession!: (res: ReturnType<typeof jsonResponse>) => void;
    localStorage.setItem(
      "tranquil_pds_session",
      JSON.stringify(mockData.session()),
    );
    mockEndpoint(
      "com.atproto.server.describeServer",
      () => jsonResponse(mockData.describeServer()),
    );
    mockEndpoint(
      "com.atproto.server.getSession",
      () =>
        new Promise((resolve) => {
          resolveSession = resolve;
        }),
    );
    setLocation("/app/dashboard", "");

    const { container, screen, waitFor } = await mountApp();

    await waitFor(() => expect(resolveSession).toBeDefined());
    expect(container.querySelector(".loading")).toBeInTheDocument();
    expect(screen.queryByText("Account manager")).not.toBeInTheDocument();

    resolveSession(
      jsonResponse(mockData.session({ preferredLocale: "ja" })),
    );

    await waitFor(() => {
      expect(screen.getByText("アカウント管理")).toBeInTheDocument();
    });
    expect(screen.queryByText("Account manager")).not.toBeInTheDocument();
    expect(document.documentElement.lang).toBe("ja");
  });

  it("lazily starts session restoration when navigating from /oauth/consent to /dashboard", async () => {
    let getSessionCalls = 0;
    localStorage.setItem(
      "tranquil_pds_session",
      JSON.stringify(mockData.session()),
    );
    mockEndpoint(
      "com.atproto.server.getSession",
      () => {
        getSessionCalls += 1;
        return new Promise(() => {});
      },
    );
    mockConsent();
    setLocation(
      "/app/oauth/consent",
      `?request_uri=${encodeURIComponent(requestUri)}`,
    );

    const { container, navigate, routes, screen, waitFor } = await mountApp();

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "PDSls" }))
        .toBeInTheDocument();
    });
    expect(getSessionCalls).toBe(0);

    navigate(routes.dashboard);

    await waitFor(() => {
      expect(getSessionCalls).toBe(1);
      expect(container.querySelector(".loading")).toBeInTheDocument();
    });
  });

  it("completes session restoration even when applying the session locale fails", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.doMock("../locales/ja.json", async () => {
      throw new Error("locale chunk failed");
    });

    localStorage.setItem(
      "tranquil_pds_session",
      JSON.stringify(mockData.session()),
    );
    mockEndpoint(
      "com.atproto.server.describeServer",
      () => jsonResponse(mockData.describeServer()),
    );
    mockEndpoint(
      "com.atproto.server.getSession",
      () => jsonResponse(mockData.session({ preferredLocale: "ja" })),
    );
    setLocation("/app/dashboard", "");

    const { screen, waitFor } = await mountApp();

    await waitFor(() => {
      expect(screen.getByText("Account manager")).toBeInTheDocument();
    });
    expect(localStorage.getItem("tranquil_pds_session")).not.toBeNull();
    expect(localStorage.getItem("tranquil-pds-locale")).toBeNull();
    expect(document.documentElement.lang).toBe("en");
  });
});
