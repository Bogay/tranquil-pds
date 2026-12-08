<script lang="ts">
  import type { Component } from 'svelte'
  import { getCurrentPath, navigate } from './lib/router.svelte'
  import { initAuth, getAuthState } from './lib/auth.svelte'
  import { initServerConfig } from './lib/serverConfig.svelte'
  import { initI18n } from './lib/i18n'
  import { isLoading as i18nLoading } from 'svelte-i18n'
  import Toast from './components/Toast.svelte'
  import Login from './routes/Login.svelte'
  import RegisterSso from './routes/RegisterSso.svelte'
  import Verify from './routes/Verify.svelte'
  import ResetPassword from './routes/ResetPassword.svelte'
  import RecoverPasskey from './routes/RecoverPasskey.svelte'
  import RequestPasskeyRecovery from './routes/RequestPasskeyRecovery.svelte'
  import Dashboard from './routes/Dashboard.svelte'
  import OAuthConsent from './routes/OAuthConsent.svelte'
  import OAuthLogin from './routes/OAuthLogin.svelte'
  import OAuthAccounts from './routes/OAuthAccounts.svelte'
  import OAuthVerifyCode from './routes/OAuthVerifyCode.svelte'
  import OAuthPasskey from './routes/OAuthPasskey.svelte'
  import OAuthDelegation from './routes/OAuthDelegation.svelte'
  import OAuthError from './routes/OAuthError.svelte'
  import SsoRegisterComplete from './routes/SsoRegisterComplete.svelte'
  import Register from './routes/Register.svelte'

  import ActAs from './routes/ActAs.svelte'
  import { _ } from './lib/i18n'
  let i18nReady = $state(false)
  initI18n().then(() => {
    i18nReady = true
  })

  const auth = $derived(getAuthState())

  function normalizePath(path: string): string {
    const pathWithoutQuery = path.split('?')[0]
    return pathWithoutQuery.length > 1
      ? pathWithoutQuery.replace(/\/+$/, '')
      : pathWithoutQuery
  }

  interface RouteConfig {
    component: Component
    requiresSessionRestore: boolean
  }

  const dashboardRoute: RouteConfig = {
    component: Dashboard,
    requiresSessionRestore: true,
  }

  const routeConfigs: Record<string, RouteConfig> = {
    '/dashboard': dashboardRoute,
    '/settings': dashboardRoute,
    '/security': dashboardRoute,
    '/sessions': dashboardRoute,
    '/connected-apps': dashboardRoute,
    '/app-passwords': dashboardRoute,
    '/comms': dashboardRoute,
    '/repo': dashboardRoute,
    '/controllers': dashboardRoute,
    '/invite-codes': dashboardRoute,
    '/did-document': dashboardRoute,
    '/admin': dashboardRoute,
    '/about': dashboardRoute,
    '/login': { component: Login, requiresSessionRestore: true },
    '/verify': { component: Verify, requiresSessionRestore: true },
    '/act-as': { component: ActAs, requiresSessionRestore: true },
    '/register': { component: Register, requiresSessionRestore: false },
    '/reset-password': { component: ResetPassword, requiresSessionRestore: false },
    '/recover-passkey': { component: RecoverPasskey, requiresSessionRestore: false },
    '/request-passkey-recovery': { component: RequestPasskeyRecovery, requiresSessionRestore: false },
    '/oauth/consent': { component: OAuthConsent, requiresSessionRestore: false },
    '/oauth/login': { component: OAuthLogin, requiresSessionRestore: false },
    '/oauth/accounts': { component: OAuthAccounts, requiresSessionRestore: false },
    '/oauth/2fa': { component: OAuthVerifyCode, requiresSessionRestore: false },
    '/oauth/totp': { component: OAuthVerifyCode, requiresSessionRestore: false },
    '/oauth/passkey': { component: OAuthPasskey, requiresSessionRestore: false },
    '/oauth/delegation': { component: OAuthDelegation, requiresSessionRestore: false },
    '/oauth/error': { component: OAuthError, requiresSessionRestore: false },
    '/oauth/sso-register': { component: SsoRegisterComplete, requiresSessionRestore: false },
    '/oauth/register': { component: Register, requiresSessionRestore: false },
    '/oauth/register-password': { component: Register, requiresSessionRestore: false },
    '/oauth/register-sso': { component: RegisterSso, requiresSessionRestore: false },
  }

  const defaultRoute: RouteConfig = {
    component: Login,
    requiresSessionRestore: true,
  }

  function resolveRoute(path: string): RouteConfig {
    return Object.hasOwn(routeConfigs, path) ? routeConfigs[path] : defaultRoute
  }

  const currentPath = $derived(normalizePath(getCurrentPath()))
  const currentRoute = $derived(resolveRoute(currentPath))
  const skipsSessionRestore = $derived(!currentRoute.requiresSessionRestore)
  const CurrentComponent = $derived(currentRoute.component)

  let oauthCallbackPending = $state(hasOAuthCallback())

  function hasOAuthCallback(): boolean {
    const params = new URLSearchParams(window.location.search)
    return !!(params.get('code') && params.get('state'))
  }

  let authInitStarted = false

  $effect(() => {
    initServerConfig()
  })

  $effect(() => {
    if (skipsSessionRestore && !oauthCallbackPending) return
    if (authInitStarted || auth.kind !== 'loading') return
    authInitStarted = true
    initAuth().then(({ oauthLoginCompleted }) => {
      if (oauthLoginCompleted) {
        navigate('/dashboard', { replace: true })
      }
      oauthCallbackPending = false
    })
  })

  const isLoading = $derived(
    !i18nReady ||
      $i18nLoading ||
      oauthCallbackPending ||
      (!skipsSessionRestore && auth.kind === 'loading')
  )

  $effect(() => {
    if (auth.kind === 'loading') return
    if (currentPath === '/') {
      if (auth.kind === 'authenticated') {
        navigate('/dashboard', { replace: true })
      } else {
        navigate('/login', { replace: true })
      }
    }
  })

</script>

<main>
  {#if isLoading}
    <div class="loading"></div>
  {:else}
    <CurrentComponent />
  {/if}
</main>
<Toast />
