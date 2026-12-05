import { beforeEach, describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import OAuthConsent from "../routes/OAuthConsent.svelte";
import { clearMocks, jsonResponse, mockEndpoint, setupFetchMock, setupIndexedDBMock } from "./mocks.ts";
import { rowCheckbox, sectionCheckbox } from "./consent-rows.ts";

const line = (name: string, tag?: string) => ({ name, tag });

const scope = (raw: string, display: object, required = false) => ({
  scope: raw,
  legacy: false,
  display,
  required,
  description: raw,
  display_name: raw === "atproto" ? "AT Protocol Access" : raw,
  granted: null,
});

const atproto = {
  scope: "atproto",
  legacy: true,
  display: { resource: "atproto", name: "atproto", lines: [line("atproto")] },
  required: true,
  description: "atproto",
  display_name: "AT Protocol Access",
  granted: null,
};

const multiRepo = "app.bsky.feed.like, app.bsky.feed.post";

const consentPayload = {
  request_uri: "urn:mock:request",
  client_id: "https://oyster.cafe",
  client_name: "Big Scope App",
  client_uri: null,
  logo_uri: null,
  scopes: [
    atproto,
    scope("repo:org.tangled.feed.star", {
      resource: "repo",
      name: "star",
      prefix: "org.tangled.feed",
      tag: "create, update, delete",
      lines: [line("repo:org.tangled.feed.star", "create, update, delete")],
    }),
    scope("repo:org.tangled.repo.pull?action=update&action=create&action=create", {
      resource: "repo",
      name: "pull",
      prefix: "org.tangled.repo",
      tag: "create, update",
      lines: [line("repo:org.tangled.repo.pull", "create, update")],
    }),
    scope("repo:org.tangled.repo.issue", {
      resource: "repo",
      name: "issue",
      prefix: "org.tangled.repo",
      tag: "create, update, delete",
      lines: [line("repo:org.tangled.repo.issue", "create, update, delete")],
    }),
    scope("repo?collection=app.bsky.feed.like&collection=app.bsky.feed.post&action=create", {
      resource: "repo",
      name: multiRepo,
      tag: "create",
      lines: [line("repo:app.bsky.feed.like", "create"), line("repo:app.bsky.feed.post", "create")],
    }),
    scope("rpc:org.tangled.repo.createRepo?aud=*", {
      resource: "rpc",
      name: "createRepo",
      prefix: "org.tangled.repo",
      tag: "aud=*",
      lines: [line("rpc:org.tangled.repo.createRepo", "aud=*")],
    }),
    scope("blob:image%2Fpng", {
      resource: "blob",
      name: "image/png",
      lines: [line("blob:image/png")],
    }),
    scope("account:email", {
      resource: "account",
      name: "email",
      tag: "read",
      lines: [line("account:email", "read")],
    }),
  ],
  permission_sets: [{
    nsid: "org.tangled.authFull",
    title: "Tangled",
    include_scope: "include:org.tangled.authFull",
    granted: null,
    expanded: [
      scope("rpc:org.tangled.repo.merge?aud=did:web:knot.example%23knot", {
        resource: "rpc",
        name: "merge",
        prefix: "org.tangled.repo",
        tag: "aud=did:web:knot.example#knot",
        lines: [line("rpc:org.tangled.repo.merge", "aud=did:web:knot.example#knot")],
      }),
      scope("repo?collection=app.bsky.feed.like&collection=app.bsky.feed.post&action=create", {
        resource: "repo",
        name: "app.bsky.feed.like, app.bsky.feed.post",
        tag: "create",
        lines: [line("repo:app.bsky.feed.like", "create"), line("repo:app.bsky.feed.post", "create")],
      }),
    ],
  }],
  failed_sets: [
    { nsid: "org.example.gone", reason: "not_found" },
    { nsid: "org.example.odd", reason: "scopes.atproto" },
  ],
  rejected_scopes: [{ scope: "bogus:x", reason: "surprise" }],
  show_consent: true,
  did: "did:plc:example",
};

const texts = (selector: string, root: ParentNode = document) =>
  Array.from(root.querySelectorAll(selector)).map((node) => node.textContent);

describe("OAuthConsent permission list", () => {
  beforeEach(() => {
    clearMocks();
    setupFetchMock();
    setupIndexedDBMock();
    Object.defineProperty(window.location, "search", {
      value: "?request_uri=urn:mock:request",
      writable: true,
      configurable: true,
    });
    mockEndpoint("/oauth/authorize/consent", () => jsonResponse(consentPayload));
    render(OAuthConsent);
    return waitFor(() => sectionCheckbox("repo"));
  });

  it("structures the scopes like by resource and then NSID authority, showing then raw scope values", () => {
    expect(texts(".consent-section-title")).toEqual(["atproto", "account", "repo", "blob", "rpc", "Permission bundles"]);
    expect(texts(".consent-group-head > :first-child")).toEqual(["org.tangled"]);
    expect(Array.from(document.querySelectorAll(".consent-row")).map((row) => texts(".consent-row-line > *", row)))
      .toEqual([
        ["AT Protocol Access", "Required"],
        ["email", "read"],
        [multiRepo, "create"],
        ["feed.star", "create, update, delete"],
        ["repo.pull", "create, update"],
        ["repo.issue", "create, update, delete"],
        ["image/png"],
        ["org.tangled.repo.createRepo", "aud=*"],
        ["Tangled"],
      ]);
    expect(texts("li > *")).toEqual([
      "rpc:org.tangled.repo.merge",
      "aud=did:web:knot.example#knot",
      "repo:app.bsky.feed.like",
      "create",
      "repo:app.bsky.feed.post",
      "create",
    ]);
    expect(document.querySelector(".consent-row label details")).toBeNull();
    expect(texts(".scope-item.failed .scope-description")).toEqual([
      "This bundle could not be found and cannot be granted.",
      "This bundle cannot be granted.",
      "This permission cannot be granted.",
    ]);
  });

  it("will be able to uncheck a section from header without having to mess with required scopes", async () => {
    await fireEvent.click(sectionCheckbox("repo"));

    await waitFor(() => expect(texts(".consent-section-count")).toContain("0/4"));
    expect(["feed.star", "repo.pull", multiRepo, "org.tangled.repo.createRepo", "AT Protocol Access"]
      .map((name) => rowCheckbox(name).checked)).toEqual([false, false, false, true, true]);
    expect(screen.getByText(/disabled some of the permissions/i)).toBeTruthy();
  });
});
