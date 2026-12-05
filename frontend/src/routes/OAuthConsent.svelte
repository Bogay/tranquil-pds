<script lang="ts">
  import { navigate, routes } from '../lib/router.svelte'
  import { _ } from '../lib/i18n'
  import ConsentRow from '../components/consent/ConsentRow.svelte'
  import {
    groupByPrefix,
    groupByResource,
    type EntryLabel,
    type LabeledRow,
  } from '../lib/scope-display'

  interface ScopeLine {
    name: string
    tag?: string
  }

  interface ScopeDisplay {
    resource: string
    name: string
    prefix?: string
    tag?: string
    lines: readonly ScopeLine[]
  }

  interface ScopeInfo {
    scope: string
    legacy: boolean
    display: ScopeDisplay
    required: boolean
    description: string
    display_name: string
    granted: boolean | null
    restricted?: boolean
    superseded?: boolean
  }

  interface PermissionSetInfo {
    nsid: string
    aud?: string
    title?: string
    detail?: string
    include_scope: string
    expanded: ScopeInfo[]
    granted: boolean | null
    restricted?: boolean
    superseded?: boolean
  }

  const KNOWN_REASONS = {
    setFailureReason: ['unreachable', 'not_found', 'not_a_permission_set', 'malformed_lexicon', 'empty_permissions'],
    scopeRejectionReason: ['unrecognized', 'not_registered'],
  } as const satisfies Record<string, readonly string[]>

  type ReasonGroup = keyof typeof KNOWN_REASONS
  type Reason<G extends ReasonGroup> = (typeof KNOWN_REASONS)[G][number]

  function knownReason<G extends ReasonGroup>(group: G, reason: string): Reason<G> | 'unknown' {
    const known: readonly Reason<G>[] = KNOWN_REASONS[group]
    return known.find((candidate) => candidate === reason) ?? 'unknown'
  }

  const reasonText = (group: ReasonGroup, reason: string): string =>
    $_(`oauth.consent.${group}.${knownReason(group, reason)}`)

  interface FailedSetInfo {
    nsid: string
    aud?: string
    reason: string
  }

  interface RejectedScopeInfo {
    scope: string
    reason: string
  }

  interface ConsentData {
    request_uri: string
    client_id: string
    client_name: string | null
    client_uri: string | null
    logo_uri: string | null
    scopes: ScopeInfo[]
    permission_sets: PermissionSetInfo[]
    transition_supersedes?: boolean
    failed_sets: FailedSetInfo[]
    rejected_scopes: RejectedScopeInfo[]
    show_consent: boolean
    did: string
    handle?: string
    is_delegation?: boolean
    controller_did?: string
    controller_handle?: string
    delegation_level?: string
  }

  interface OAuthErrorBody {
    error?: string
    error_description?: string
  }

  let loading = $state(true)
  let error = $state<string | null>(null)
  let submitting = $state(false)
  let consentData = $state<ConsentData | null>(null)
  let scopeSelections = $state<Record<string, boolean>>({})
  let rememberChoice = $state(false)

  function getRequestUri(): string | null {
    const params = new URLSearchParams(window.location.search)
    return params.get('request_uri')
  }

  async function tryRenewRequest(requestUri: string): Promise<boolean> {
    try {
      const response = await fetch('/oauth/authorize/renew', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ request_uri: requestUri }),
      })
      if (!response.ok) return false
      const data = await response.json()
      return data.renewed === true
    } catch {
      return false
    }
  }

  type ConsentLoad =
    | { kind: 'loaded'; response: Response }
    | { kind: 'failed'; body: OAuthErrorBody }

  async function loadConsent(url: string): Promise<ConsentLoad> {
    const response = await fetch(url)
    return response.ok ? { kind: 'loaded', response } : { kind: 'failed', body: await response.json() }
  }

  async function fetchConsentData() {
    const requestUri = getRequestUri()
    if (!requestUri) {
      console.error('[OAuthConsent] No request_uri in URL')
      error = $_('oauth.error.genericError')
      loading = false
      return
    }

    try {
      const consentUrl = `/oauth/authorize/consent?request_uri=${encodeURIComponent(requestUri)}`
      const first = await loadConsent(consentUrl)
      const expired = first.kind === 'failed' && first.body.error === 'expired_request'
      const result = expired && (await tryRenewRequest(requestUri)) ? await loadConsent(consentUrl) : first
      if (result.kind === 'failed') {
        console.error('[OAuthConsent] Consent fetch failed:', result.body)
        error = result.body.error_description || result.body.error || $_('oauth.error.genericError')
        return
      }
      const data: ConsentData = await result.response.json()

      if (!data.scopes || !Array.isArray(data.scopes)) {
        console.error('[OAuthConsent] Invalid scopes data:', data.scopes)
        error = 'Invalid consent data received'
        return
      }

      consentData = data
      scopeSelections = Object.fromEntries([
        ...data.scopes.filter((s) => !s.restricted).map((s) => [s.scope, s.required || (s.granted ?? true)]),
        ...(data.permission_sets ?? []).filter((s) => !s.restricted).map((s) => [s.include_scope, s.granted ?? true]),
      ])

      if (!data.show_consent) {
        await submitConsent()
      }
    } catch (e) {
      console.error('[OAuthConsent] Error during consent fetch:', e)
      error = $_('oauth.error.genericError')
    } finally {
      loading = false
    }
  }

  async function submitConsent() {
    if (!consentData) {
      console.error('[OAuthConsent] submitConsent called but no consentData')
      return
    }

    submitting = true
    let approvedScopes = Object.entries(scopeSelections)
      .filter(([_, approved]) => approved)
      .map(([scope]) => scope)

    if (
      approvedScopes.length === 0 &&
      consentData.scopes.length === 0 &&
      (consentData.permission_sets?.length ?? 0) === 0
    ) {
      approvedScopes = ['atproto']
    }

    try {
      const response = await fetch('/oauth/authorize/consent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          request_uri: consentData.request_uri,
          approved_scopes: approvedScopes,
          remember: rememberChoice,
        }),
      })

      if (!response.ok) {
        const data = await response.json()
        console.error('[OAuthConsent] Submit failed:', data)
        error = data.error_description || data.error || $_('oauth.error.genericError')
        submitting = false
        return
      }

      const data = await response.json()
      if (data.redirect_uri) {
        window.location.href = data.redirect_uri
      } else {
        console.error('[OAuthConsent] No redirect_uri in response')
        error = 'Authorization failed - no redirect received'
        submitting = false
      }
    } catch (e) {
      console.error('[OAuthConsent] Submit error:', e)
      error = $_('oauth.error.genericError')
      submitting = false
    }
  }

  async function handleDeny() {
    if (!consentData) return

    submitting = true
    try {
      const response = await fetch('/oauth/authorize/deny', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ request_uri: consentData.request_uri })
      })

      if (response.redirected) {
        window.location.href = response.url
      }
    } catch {
      error = $_('oauth.error.genericError')
      submitting = false
    }
  }

  const TRANSITION_GENERIC = 'transition:generic'

  let transitionGenericSelected = $derived(scopeSelections[TRANSITION_GENERIC] === true)

  let anyDeselected = $derived(
    Object.values(scopeSelections).some((selected) => selected === false)
  )

  function isSupersededNow(item: { superseded?: boolean }): boolean {
    return Boolean(consentData?.transition_supersedes && item.superseded && transitionGenericSelected)
  }

  const toggleable = (item: { required?: boolean; superseded?: boolean }): boolean =>
    !item.required && !isSupersededNow(item)

  function supersededByGeneric(): readonly string[] {
    return [
      ...(consentData?.scopes ?? []).filter((s) => s.superseded && !s.restricted).map((s) => s.scope),
      ...(consentData?.permission_sets ?? [])
        .filter((set) => set.superseded && !set.restricted)
        .map((set) => set.include_scope),
    ]
  }

  function setScopes(scopes: readonly string[], value: boolean) {
    const cascade = value && scopes.includes(TRANSITION_GENERIC) ? supersededByGeneric() : []
    scopeSelections = {
      ...scopeSelections,
      ...Object.fromEntries(scopes.map((scope) => [scope, value])),
      ...Object.fromEntries(cascade.map((scope) => [scope, true])),
    }
  }

  function handleScopeToggle(scope: string) {
    setScopes([scope], !scopeSelections[scope])
  }

  const toggleableScopes = (scopes: readonly ScopeInfo[]): readonly string[] =>
    scopes.filter(toggleable).map((info) => info.scope)

  const rowLabel = (info: ScopeInfo): EntryLabel =>
    info.legacy
      ? { name: localizedScope(info, 'name'), literal: false }
      : { name: info.display.name, prefix: info.display.prefix, tag: info.display.tag, literal: true }

  $effect(() => {
    fetchConsentData()
  })

  let grantedScopes = $derived(consentData ? consentData.scopes.filter(s => !s.restricted) : [])
  let approvableSets = $derived(consentData ? (consentData.permission_sets ?? []).filter(s => !s.restricted) : [])
  let scopeSections = $derived(
    groupByResource(grantedScopes, (info) => info.display.resource)
      .map(([section, entries]) => ({
        section,
        selectable: toggleableScopes(entries),
        groups: groupByPrefix(entries.map((info): LabeledRow<ScopeInfo> => ({ item: info, label: rowLabel(info) }))),
      }))
  )
  let toggleableSets = $derived(approvableSets.filter(toggleable).map((set) => set.include_scope))

  let restrictedScopes = $derived(consentData ? consentData.scopes.filter(s => s.restricted) : [])
  let limitedBundles = $derived(
    consentData ? (consentData.permission_sets ?? []).filter(s => s.expanded.some(e => e.restricted)) : []
  )
  let failedSets = $derived(consentData?.failed_sets ?? [])
  let rejectedScopes = $derived(consentData?.rejected_scopes ?? [])
  let hasUnavailable = $derived(
    [restrictedScopes, limitedBundles, failedSets, rejectedScopes].some((list) => list.length > 0)
  )

  const GRANULAR_RESOURCES: readonly string[] = ['repo', 'rpc', 'blob', 'account', 'identity', 'include']

  let hasGranularScopes = $derived(
    (consentData?.scopes.some((s) => GRANULAR_RESOURCES.includes(s.display.resource)) ?? false) ||
    ((consentData?.permission_sets?.length ?? 0) > 0)
  )

  function localizedScope(scope: ScopeInfo, field: 'name' | 'description'): string {
    const fallback = field === 'name' ? scope.display_name : scope.description
    if (scope.display.resource !== 'atproto') return fallback
    const localeKey = hasGranularScopes ? 'atprotoWithGranular' : 'atproto'
    return $_(`oauth.consent.scopes.${localeKey}.${field}`, { default: fallback })
  }

  function delegationLimitText(level: string): string {
    switch (level) {
      case 'Viewer':
        return $_('oauthConsent.viewerLimitedDesc')
      case 'Editor':
        return $_('oauthConsent.editorLimitedDesc')
      default:
        return $_('oauthConsent.permissionsLimitedDesc', { values: { level } })
    }
  }
</script>

{#snippet notice(title: string, body: string, role?: 'status')}
  <div class="permissions-notice" {role}>
    <div class="notice-header">
      <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
      <span>{title}</span>
    </div>
    <p class="notice-text">{body}</p>
  </div>
{/snippet}

{#snippet scopeList(scopes: readonly ScopeInfo[])}
  <ul class="scope-set-list">
    {#each scopes.flatMap((info) => info.display.lines) as { name, tag }}
      <li><span class="scope-raw">{name}</span>{#if tag}<span class="consent-row-tag">{tag}</span>{/if}</li>
    {/each}
  </ul>
{/snippet}

{#snippet sectionHeader(title: string, granted: number, total: number, onToggle: (value: boolean) => void)}
  {#if total > 0}
    <label class="consent-section-head">
      <input
        type="checkbox"
        checked={granted === total}
        indeterminate={granted > 0 && granted !== total}
        disabled={submitting}
        onchange={() => onToggle(granted !== total)}
      />
      <span class="consent-section-title">{title}</span>
      <span class="consent-section-count">{granted}/{total}</span>
    </label>
  {:else}
    <div class="consent-section-head">
      <span class="consent-section-title">{title}</span>
    </div>
  {/if}
{/snippet}

<div class="consent-container">
  {#if loading}
    <div class="loading"></div>
  {:else if error}
    <div class="error-container">
      <h1>{$_('oauth.error.title')}</h1>
      <div class="error">{error}</div>
      <button type="button" onclick={() => navigate(routes.login)}>
        {$_('common.backToLogin')}
      </button>
    </div>
  {:else if consentData}
    <div class="split-layout sidebar-left">
      <div class="client-panel">
        <div class="client-info">
          {#if consentData.logo_uri}
            <img src={consentData.logo_uri} alt="" class="client-logo" />
          {/if}
          <h1>{consentData.client_name || $_('oauth.consent.title')}</h1>
          <p class="subtitle">{$_('oauth.consent.appWantsAccess', { values: { app: '' } })}</p>
          {#if consentData.client_uri}
            <a href={consentData.client_uri} target="_blank" rel="noopener noreferrer" class="client-link">
              {consentData.client_uri}
            </a>
          {/if}
        </div>

        <div class="account-info">
          {#if consentData.is_delegation}
            <div class="delegation-badge">{$_('oauthConsent.delegatedAccess')}</div>
            <div class="delegation-info">
              <div class="info-row">
                <span class="consent-account-label">{$_('oauthConsent.actingAs')}</span>
                <span class="consent-account-did">{consentData.did}</span>
              </div>
              <div class="info-row">
                <span class="consent-account-label">{$_('oauthConsent.controller')}</span>
                <span class="consent-account-handle">@{consentData.controller_handle || consentData.controller_did}</span>
              </div>
              <div class="info-row">
                <span class="consent-account-label">{$_('oauthConsent.accessLevel')}</span>
                <span class="level-badge level-{consentData.delegation_level?.toLowerCase()}">{consentData.delegation_level}</span>
              </div>
            </div>
            {#if consentData.delegation_level && consentData.delegation_level !== 'Owner'}
              {@render notice($_('oauthConsent.permissionsLimited'), delegationLimitText(consentData.delegation_level))}
            {/if}
          {:else}
            <span class="consent-account-label">{$_('oauth.consent.signingInAs')}</span>
            {#if consentData.handle}
              <span class="consent-account-handle">@{consentData.handle}</span>
            {/if}
            <span class="consent-account-did">{consentData.did}</span>
          {/if}
        </div>

        {#if transitionGenericSelected}
          {@render notice(
            $_('oauth.consent.supersedeWarningTitle'),
            $_(consentData.transition_supersedes ? 'oauth.consent.supersedeWarningBodyMixed' : 'oauth.consent.supersedeWarningBody'),
            'status'
          )}
        {/if}

        {#if anyDeselected}
          {@render notice($_('oauth.consent.deselectedWarningTitle'), $_('oauth.consent.deselectedWarningBody'), 'status')}
        {/if}
      </div>

      <div class="permissions-panel">
        <div class="scopes-section">
          <h2>{$_('oauth.consent.permissionsRequested')}</h2>
          {#if consentData.scopes.length === 0}
            <div class="read-only-notice">
              <div class="scope-item read-only">
                <div class="scope-info">
                  <span class="scope-name">{$_('oauthConsent.readOnlyAccess')}</span>
                  <span class="scope-description">{$_('oauthConsent.readOnlyDesc')}</span>
                </div>
              </div>
            </div>
          {/if}

          {#if grantedScopes.length > 0 || approvableSets.length > 0}
          <div class="consent-list">
            {#each scopeSections as { section, selectable, groups }}
              <div class="consent-section">
                {@render sectionHeader(
                  section,
                  selectable.filter((scope) => scopeSelections[scope]).length,
                  selectable.length,
                  (value) => setScopes(selectable, value)
                )}
                {#each groups as group}
                  {#if group.prefix}
                    <div class="consent-group-head">
                      <span>{group.prefix}</span>
                      <span class="consent-group-count">{group.rows.length}</span>
                    </div>
                  {/if}
                  <div class:consent-group-grid={group.prefix !== undefined}>
                    {#each group.rows as { item: info, label }}
                      {@const superseded = isSupersededNow(info)}
                      <ConsentRow
                        name={label.name}
                        tag={label.tag}
                        literal={label.literal}
                        description={label.literal ? undefined : localizedScope(info, 'description')}
                        notes={superseded ? [$_('oauth.consent.supersededNote')] : []}
                        required={info.required}
                        checked={superseded || (scopeSelections[info.scope] ?? false)}
                        disabled={info.required || submitting || superseded}
                        onToggle={() => handleScopeToggle(info.scope)}
                      />
                    {/each}
                  </div>
                {/each}
              </div>
            {/each}

            {#if approvableSets.length}
              <div class="consent-section">
                {@render sectionHeader(
                  $_('oauth.consent.permissionSets'),
                  toggleableSets.filter((scope) => scopeSelections[scope]).length,
                  toggleableSets.length,
                  (value) => setScopes(toggleableSets, value)
                )}
                {#each approvableSets as set}
                  {@const granted = set.expanded.filter((s) => !s.restricted)}
                  {@const superseded = isSupersededNow(set)}
                  <ConsentRow
                    name={set.title ?? set.nsid}
                    description={set.detail}
                    notes={set.expanded.some(s => s.restricted) ? [$_('oauth.consent.setPartiallyLimited')] : []}
                    checked={superseded || (scopeSelections[set.include_scope] ?? false)}
                    disabled={submitting || superseded}
                    onToggle={() => handleScopeToggle(set.include_scope)}
                  >
                    <details class="scope-set-details">
                      <summary>{$_('oauth.consent.showIncludedScopes', { values: { count: granted.length } })}</summary>
                      {@render scopeList(granted)}
                    </details>
                  </ConsentRow>
                {/each}
              </div>
            {/if}
          </div>
          {/if}

          {#if hasUnavailable}
            <div class="scope-group unavailable">
              <h3 class="category-title">{$_('oauth.consent.unavailablePermissions')}</h3>

              {#if restrictedScopes.length || limitedBundles.length}
                <p class="unavailable-subhead">{$_('oauth.consent.unavailableLimited')}</p>
                {#each restrictedScopes as scope}
                  <div class="scope-item restricted">
                    <div class="scope-info">
                      <span class="scope-name">{localizedScope(scope, 'name')}</span>
                      <span class="scope-description scope-raw">{scope.scope}</span>
                    </div>
                  </div>
                {/each}
                {#each limitedBundles as set}
                  <div class="scope-item restricted">
                    <div class="scope-info">
                      <span class="scope-name">{set.title ?? set.nsid}</span>
                      {@render scopeList(set.expanded.filter((s) => s.restricted))}
                    </div>
                  </div>
                {/each}
              {/if}

              {#if failedSets.length}
                <p class="unavailable-subhead">{$_('oauth.consent.unavailableFailed')}</p>
                {#each failedSets as f}
                  <div class="scope-item failed">
                    <div class="scope-info">
                      <span class="scope-name">{f.nsid}{#if f.aud} ({f.aud}){/if}</span>
                      <span class="scope-description">{reasonText('setFailureReason', f.reason)}</span>
                    </div>
                  </div>
                {/each}
              {/if}

              {#if rejectedScopes.length}
                <p class="unavailable-subhead">{$_('oauth.consent.unavailableRejected')}</p>
                {#each rejectedScopes as r}
                  <div class="scope-item failed">
                    <div class="scope-info">
                      <span class="scope-name scope-raw">{r.scope}</span>
                      <span class="scope-description">{reasonText('scopeRejectionReason', r.reason)}</span>
                    </div>
                  </div>
                {/each}
              {/if}
            </div>
          {/if}
        </div>

        <label class="remember-choice">
          <input type="checkbox" bind:checked={rememberChoice} disabled={submitting} />
          <span>{$_('oauth.consent.rememberChoiceLabel')}</span>
        </label>
      </div>
    </div>

    <div class="actions">
      <button type="button" class="cancel" onclick={handleDeny} disabled={submitting}>
        {$_('oauth.consent.deny')}
      </button>
      <button type="button" onclick={submitConsent} disabled={submitting}>
        {submitting ? $_('oauth.consent.authorizing') : $_('oauth.consent.authorize')}
      </button>
    </div>
  {:else}
    <div class="error-container">
      <h1>{$_('oauth.consent.unexpectedState.title')}</h1>
      <p style="color: var(--text-secondary);">
        {$_('oauth.consent.unexpectedState.description')}
      </p>
      <p style="color: var(--text-muted); font-size: 0.75rem; font-family: monospace;">
        loading={loading}, error={error ? 'set' : 'null'}, consentData={consentData ? 'set' : 'null'}, submitting={submitting}
      </p>
      <button type="button" onclick={() => window.location.reload()}>
        {$_('oauth.consent.unexpectedState.reload')}
      </button>
    </div>
  {/if}
</div>
