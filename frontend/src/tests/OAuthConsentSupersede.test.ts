import { beforeEach, describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import OAuthConsent from "../routes/OAuthConsent.svelte";
import {
  clearMocks,
  jsonResponse,
  mockEndpoint,
  setupFetchMock,
  setupIndexedDBMock,
} from "./mocks.ts";
import { rowCheckbox } from "./consent-rows.ts";

const consentPayload = {
  request_uri: "urn:mock:request",
  client_id: "https://example.com",
  client_name: "Mixed Scope App",
  client_uri: null,
  logo_uri: null,
  transition_supersedes: true,
  scopes: [
    {
      scope: "atproto",
      legacy: true,
      display: { resource: "atproto", name: "atproto", lines: [{ name: "atproto" }] },
      required: true,
      description: "Baseline",
      display_name: "AT Protocol Access",
      granted: null,
      superseded: false,
    },
    {
      scope: "transition:generic",
      legacy: true,
      display: { resource: "transition", name: "generic", lines: [{ name: "transition:generic" }] },
      required: false,
      description: "Broad access",
      display_name: "Generic Access",
      granted: null,
      superseded: false,
    },
    {
      scope: "repo:app.bsky.feed.post?action=create",
      legacy: false,
      display: {
        resource: "repo",
        name: "post",
        prefix: "app.bsky.feed",
        tag: "create",
        lines: [{ name: "repo:app.bsky.feed.post", tag: "create" }],
      },
      required: false,
      description: "Create posts",
      display_name: "repo:app.bsky.feed.post",
      granted: null,
      superseded: true,
    },
    {
      scope: "account:email?action=manage",
      legacy: false,
      display: {
        resource: "account",
        name: "email",
        tag: "manage",
        lines: [{ name: "account:email", tag: "manage" }],
      },
      required: false,
      description: "Manage email",
      display_name: "account:email",
      granted: null,
      superseded: false,
    },
    {
      scope: "transition:chat.bsky",
      legacy: true,
      display: { resource: "transition", name: "chat.bsky", lines: [{ name: "transition:chat.bsky" }] },
      required: false,
      description: "Chat access",
      display_name: "Chat Access",
      granted: null,
      superseded: false,
    },
  ],
  permission_sets: [],
  failed_sets: [],
  rejected_scopes: [],
  show_consent: true,
  did: "did:plc:example",
};

describe("OAuthConsent transition:generic supersede behaviour", () => {
  beforeEach(() => {
    clearMocks();
    setupFetchMock();
    setupIndexedDBMock();
    Object.defineProperty(window.location, "search", {
      value: "?request_uri=urn:mock:request",
      writable: true,
      configurable: true,
    });
    mockEndpoint("/oauth/authorize/consent", () =>
      jsonResponse(consentPayload),
    );
  });

  it("warns that the itemised scopes are redundant", async () => {
    render(OAuthConsent);
    await waitFor(() =>
      expect(screen.getByText(/asked for broad access/i)).toBeTruthy(),
    );
    expect(
      screen.getByText(/specific permissions are meaningless/i),
    ).toBeTruthy();
  });

  it("warns about transition:generic even when nothing is superseded", async () => {
    mockEndpoint("/oauth/authorize/consent", () =>
      jsonResponse({
        ...consentPayload,
        transition_supersedes: false,
        scopes: consentPayload.scopes
          .filter((s) => !s.superseded)
          .map((s) => ({ ...s, superseded: false })),
      }),
    );
    render(OAuthConsent);

    await waitFor(() =>
      expect(screen.getByText(/asked for broad access/i)).toBeTruthy(),
    );
    expect(screen.getByText(/full read and write access/i)).toBeTruthy();
    expect(
      screen.queryByText(/specific permissions are meaningless/i),
    ).toBeNull();
  });

  it("drops the warning once transition:generic is declined", async () => {
    render(OAuthConsent);
    await waitFor(() => expect(rowCheckbox("Generic Access")).toBeTruthy());

    await fireEvent.click(rowCheckbox("Generic Access"));
    await waitFor(() =>
      expect(screen.queryByText(/asked for broad access/i)).toBeNull(),
    );
  });

  it("locks superseded scopes checked while transition:generic is selected", async () => {
    render(OAuthConsent);
    await waitFor(() => expect(rowCheckbox("Generic Access")).toBeTruthy());

    const superseded = rowCheckbox("app.bsky.feed.post");
    expect(superseded.checked).toBe(true);
    expect(superseded.disabled).toBe(true);
  });

  it("leaves scopes generic does not cover editable", async () => {
    render(OAuthConsent);
    await waitFor(() => expect(rowCheckbox("Chat Access")).toBeTruthy());

    expect(rowCheckbox("Chat Access").disabled).toBe(false);
    expect(rowCheckbox("email").disabled).toBe(false);
  });

  it("warns once a requested permission is switched off", async () => {
    render(OAuthConsent);
    await waitFor(() => expect(rowCheckbox("Chat Access")).toBeTruthy());

    expect(screen.queryByText(/disabled some of the permissions/i)).toBeNull();
    await fireEvent.click(rowCheckbox("Chat Access"));
    await waitFor(() =>
      expect(
        screen.getByText(/disabled some of the permissions/i),
      ).toBeTruthy(),
    );
  });

  it("hands control back once transition:generic is unchecked", async () => {
    render(OAuthConsent);
    await waitFor(() => expect(rowCheckbox("Generic Access")).toBeTruthy());

    await fireEvent.click(rowCheckbox("Generic Access"));

    await waitFor(() =>
      expect(rowCheckbox("app.bsky.feed.post").disabled).toBe(false),
    );
  });

  it("re-locks them when transition:generic is selected again", async () => {
    render(OAuthConsent);
    await waitFor(() => expect(rowCheckbox("Generic Access")).toBeTruthy());

    const generic = rowCheckbox("Generic Access");
    await fireEvent.click(generic);
    await waitFor(() =>
      expect(rowCheckbox("app.bsky.feed.post").disabled).toBe(false),
    );

    await fireEvent.click(rowCheckbox("app.bsky.feed.post"));
    await fireEvent.click(rowCheckbox("Generic Access"));

    await waitFor(() => {
      const superseded = rowCheckbox("app.bsky.feed.post");
      expect(superseded.disabled).toBe(true);
      expect(superseded.checked).toBe(true);
    });
  });
});
