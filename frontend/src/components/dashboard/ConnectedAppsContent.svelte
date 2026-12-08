<script lang="ts">
  import { onMount } from 'svelte'
  import { _ } from '../../lib/i18n'
  import { api, ApiError } from '../../lib/api'
  import { toast } from '../../lib/toast.svelte'
  import { formatDateTime } from '../../lib/date'
  import { navigate, routes } from '../../lib/router.svelte'
  import type { ConnectedApp, Session, SessionInfo } from '../../lib/types/api'

  interface Props {
    session: Session
  }

  let { session }: Props = $props()

  let apps = $state<ConnectedApp[]>([])
  let loading = $state(true)

  onMount(async () => {
    await loadApps()
  })

  async function loadApps() {
    loading = true
    try {
      const result = await api.listConnectedApps(session.accessJwt)
      apps = result.apps
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : $_('connectedApps.failedToLoad'))
    } finally {
      loading = false
    }
  }

  async function revokeChoices(app: ConnectedApp) {
    if (!confirm($_('connectedApps.revokeConfirm', { values: { app: app.clientName } }))) return
    try {
      await api.revokeAppChoices(session.accessJwt, app.clientId)
      apps = apps.map(a => a.clientId === app.clientId ? { ...a, rememberedScopes: [] } : a)
      toast.success($_('connectedApps.choicesRevoked'))
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : $_('connectedApps.failedToRevoke'))
    }
  }

  async function revokeSession(s: SessionInfo) {
    const msg = s.isCurrent
      ? $_('sessions.revokeCurrentConfirm')
      : $_('sessions.revokeConfirm')
    if (!confirm(msg)) return
    try {
      await api.revokeSession(session.accessJwt, s.id)
      if (s.isCurrent) {
        navigate(routes.login)
      } else {
        apps = apps.map(a => ({ ...a, sessions: a.sessions.filter(other => other.id !== s.id) }))
        toast.success($_('sessions.sessionRevoked'))
      }
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : $_('sessions.failedToRevoke'))
    }
  }

  function timeAgo(dateStr: string): string {
    const date = new Date(dateStr)
    const now = new Date()
    const diff = now.getTime() - date.getTime()
    const days = Math.floor(diff / (1000 * 60 * 60 * 24))
    const hours = Math.floor(diff / (1000 * 60 * 60))
    const minutes = Math.floor(diff / (1000 * 60))
    if (days > 0) return $_('sessions.daysAgo', { values: { count: days } })
    if (hours > 0) return $_('sessions.hoursAgo', { values: { count: hours } })
    if (minutes > 0) return $_('sessions.minutesAgo', { values: { count: minutes } })
    return $_('sessions.justNow')
  }
</script>

<div class="connected-apps">
  {#if loading}
    <div class="loading">{$_('common.loading')}</div>
  {:else if apps.length === 0}
    <p class="empty">{$_('connectedApps.noApps')}</p>
  {:else}
    {#each apps as app}
      <section>
        <h3>{app.clientName}</h3>
        <p class="section-description">{app.clientId}</p>

        <div class="app-block">
          <h4>{$_('connectedApps.rememberedChoices')}</h4>
          {#if app.rememberedScopes.length === 0}
            <p class="empty-hint">{$_('connectedApps.noRememberedChoices')}</p>
          {:else}
            <div class="app-item">
              <span class="password-meta">
                {#each app.rememberedScopes as scope}
                  <span class="scope-badge">{scope}</span>
                {/each}
              </span>
              <button type="button" class="sm danger-outline" onclick={() => revokeChoices(app)}>
                {$_('connectedApps.revoke')}
              </button>
            </div>
          {/if}
        </div>

        <div class="app-block">
          <h4>{$_('dashboard.navSessions')}</h4>
          {#if app.sessions.length === 0}
            <p class="empty-hint">{$_('sessions.noSessions')}</p>
          {:else}
            <div class="app-list">
              {#each app.sessions as s}
                <div class="app-item">
                  <div class="session-info">
                    {#if s.isCurrent}
                      <div class="session-header">
                        <span class="badge current">{$_('sessions.current')}</span>
                      </div>
                    {/if}
                    <div class="session-details">
                      <div class="detail">
                        <span class="detail-label">{$_('sessions.created')}</span>
                        <span class="detail-value">{timeAgo(s.createdAt)}</span>
                      </div>
                      <div class="detail">
                        <span class="detail-label">{$_('sessions.expires')}</span>
                        <span class="detail-value">{formatDateTime(s.expiresAt)}</span>
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    class="sm secondary"
                    class:danger={!s.isCurrent}
                    onclick={() => revokeSession(s)}
                  >
                    {s.isCurrent ? $_('sessions.signOut') : $_('sessions.revoke')}
                  </button>
                </div>
              {/each}
            </div>
          {/if}
        </div>
      </section>
    {/each}
    <div class="actions-bar">
      <button type="button" class="sm tertiary" onclick={loadApps}>{$_('common.refresh')}</button>
    </div>
  {/if}
</div>
