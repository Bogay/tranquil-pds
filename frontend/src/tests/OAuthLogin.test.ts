import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import OAuthLogin from "../routes/OAuthLogin.svelte";
import { clearMocks, jsonResponse, mockEndpoint, setupFetchMock } from "./mocks.ts";

const requestUri = "urn:mock:request";
const options = { publicKey: { challenge: "AQID", rpId: "localhost" } };
const bytes = new Uint8Array([1, 2, 3]).buffer;
const assertion = {
  id: "passkey",
  type: "public-key",
  rawId: bytes,
  response: {
    clientDataJSON: bytes,
    authenticatorData: bytes,
    signature: bytes,
    userHandle: bytes,
  },
};

const getCredential = vi.fn<(options: CredentialRequestOptions) => Promise<unknown>>();
const start = vi.fn((_url: string, _init?: RequestInit) => jsonResponse({ options }));
const finish = vi.fn((_url: string, _init?: RequestInit) => jsonResponse({ needs_totp: true }));

function passkeyButton() {
  return screen.getByRole("button", { name: /use passkey/i });
}

function startBody() {
  return JSON.parse(start.mock.lastCall?.[1]?.body as string);
}

function pendingCredential() {
  let resolve!: (value: unknown) => void;
  getCredential.mockImplementationOnce(() => new Promise((done) => { resolve = done; }));
  return (value: unknown) => resolve(value);
}

function nextTask() {
  return new Promise<void>((resolve) => setTimeout(resolve, 0));
}

describe("OAuthLogin automatic passkey prompt", () => {
  beforeEach(() => {
    clearMocks();
    setupFetchMock();
    vi.clearAllMocks();
    getCredential.mockReset().mockResolvedValue(null);
    window.location.search = `?request_uri=${encodeURIComponent(requestUri)}`;
    vi.stubGlobal("PublicKeyCredential", class {});
    vi.stubGlobal("navigator", { credentials: { get: getCredential } });
    mockEndpoint("/oauth/authorize", () => jsonResponse({ client_name: "Test app", auto_prompt_passkey: true }));
    mockEndpoint("/oauth/sso/providers", () => jsonResponse({ providers: [] }));
    mockEndpoint("/oauth/passkey/start", start);
    mockEndpoint("/oauth/passkey/finish", finish);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    window.location.search = "";
  });

  it("requires a click when automatic passkey prompting is disabled", async () => {
    mockEndpoint("/oauth/authorize", () => jsonResponse({ auto_prompt_passkey: false }));
    render(OAuthLogin);
    await nextTask();
    expect(start).not.toHaveBeenCalled();
    await fireEvent.click(passkeyButton());
    await waitFor(() => expect(getCredential).toHaveBeenCalledTimes(1));
    expect(getCredential.mock.lastCall?.[0].signal).toBeUndefined();
  });

  it("does not prompt if the page closes before the settings arrive", async () => {
    const view = render(OAuthLogin);
    view.unmount();
    await nextTask();
    expect(start).not.toHaveBeenCalled();
  });

  it("opens a username-free picker on arrival and finishes via the existing passkey flow", async () => {
    getCredential.mockResolvedValueOnce(assertion);
    render(OAuthLogin);

    await waitFor(() => expect(finish).toHaveBeenCalledTimes(1));
    expect(startBody()).toEqual({ request_uri: requestUri });
    expect(getCredential).toHaveBeenCalledTimes(1);
    expect(getCredential.mock.lastCall?.[0].mediation).toBeUndefined();
    expect(getCredential.mock.lastCall?.[0].publicKey?.allowCredentials).toEqual([]);
    expect(JSON.parse(finish.mock.lastCall?.[1]?.body as string)).toMatchObject({
      request_uri: requestUri,
      credential: { id: "passkey", response: { userHandle: "AQID" } },
    });
  });

  it("leaves the manual button available after dismissal without retrying", async () => {
    getCredential.mockRejectedValueOnce(new DOMException("cancelled by test", "NotAllowedError"));
    render(OAuthLogin);
    await waitFor(() => expect(getCredential).toHaveBeenCalled());
    await nextTask();
    expect(start).toHaveBeenCalledTimes(1);
    expect(getCredential).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("No passkey available for this site")).not.toBeInTheDocument();
    const button = passkeyButton();
    expect(button).toBeEnabled();
    getCredential.mockResolvedValueOnce(assertion);
    await fireEvent.click(button);
    await waitFor(() => expect(finish).toHaveBeenCalledTimes(1));
    expect(getCredential).toHaveBeenCalledTimes(2);
    expect(startBody()).toEqual({ request_uri: requestUri });
  });

  it("waits for the automatic start before manually requesting a replacement challenge", async () => {
    let resume!: (response: ReturnType<typeof jsonResponse>) => void;
    const automaticStart = new Promise<ReturnType<typeof jsonResponse>>((resolve) => { resume = resolve; });
    const racingStart = vi.fn().mockReturnValueOnce(automaticStart).mockReturnValue(jsonResponse({ options }));
    mockEndpoint("/oauth/passkey/start", racingStart);
    getCredential.mockResolvedValueOnce(assertion);
    render(OAuthLogin);
    await waitFor(() => expect(racingStart).toHaveBeenCalledTimes(1));
    await fireEvent.click(passkeyButton());
    expect(racingStart).toHaveBeenCalledTimes(1);
    resume(jsonResponse({ options }));
    await waitFor(() => expect(finish).toHaveBeenCalledTimes(1));
    expect(racingStart).toHaveBeenCalledTimes(2);
    expect(getCredential).toHaveBeenCalledTimes(1);
    expect(getCredential.mock.lastCall?.[0].signal).toBeUndefined();
  });

  it("aborts the pending picker when SSO is chosen and ignores a late assertion", async () => {
    const resolveCredential = pendingCredential();
    mockEndpoint("/oauth/sso/providers", () => jsonResponse({ providers: [{ provider: "oidc", icon: "oidc", name: "Pocket ID" }] }));
    const sso = vi.fn(() => jsonResponse({ error: "test only" }, 400));
    mockEndpoint("/oauth/sso/initiate", sso);
    render(OAuthLogin);
    const button = await screen.findByRole("button", { name: "Pocket ID" });
    await waitFor(() => expect(getCredential).toHaveBeenCalledTimes(1));
    await fireEvent.click(button);
    expect(getCredential.mock.lastCall?.[0].signal?.aborted).toBe(true);
    expect(sso).toHaveBeenCalledTimes(1);
    resolveCredential(assertion);
    await nextTask();
    expect(finish).not.toHaveBeenCalled();
  });

  it("keeps password sign-in usable and drops the picker when the user types a handle", async () => {
    const resolveCredential = pendingCredential();
    const signIn = vi.fn((_url: string, init?: RequestInit) => init?.method === "POST"
      ? jsonResponse({ needs_totp: true })
      : jsonResponse({ client_name: "Test app", auto_prompt_passkey: true }));
    mockEndpoint("/oauth/authorize", signIn);
    mockEndpoint("/oauth/security-status", () => jsonResponse({ isDelegated: false }));
    const { container } = render(OAuthLogin);
    await waitFor(() => expect(getCredential).toHaveBeenCalledTimes(1));
    const handle = screen.getByRole("textbox", { name: "Handle" });
    const password = container.querySelector("input[type=password]")!;
    await fireEvent.input(handle, { target: { value: "test-user" } });
    expect(getCredential.mock.lastCall?.[0].signal?.aborted).toBe(true);
    await fireEvent.input(password, { target: { value: "test-password" } });
    await fireEvent.submit(handle.closest("form")!);
    expect(JSON.parse(signIn.mock.lastCall?.[1]?.body as string)).toMatchObject({
      request_uri: requestUri,
      username: "test-user",
      password: "test-password",
    });
    resolveCredential(assertion);
    await nextTask();
    expect(finish).not.toHaveBeenCalled();
  });

  it("aborts the pending picker when leaving the page", async () => {
    const resolveCredential = pendingCredential();
    const view = render(OAuthLogin);
    await waitFor(() => expect(getCredential).toHaveBeenCalledTimes(1));
    view.unmount();
    expect(getCredential.mock.lastCall?.[0].signal?.aborted).toBe(true);
    resolveCredential(null);
  });

  it("does not open a picker on an OAuth error page", async () => {
    window.location.search += "&error=sign_in_failed";
    render(OAuthLogin);
    await screen.findByText("sign_in_failed");
    expect(start).not.toHaveBeenCalled();
    expect(getCredential).not.toHaveBeenCalled();
  });
});
