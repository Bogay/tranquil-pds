<script lang="ts">
  import { _ } from '../i18n'

  interface Props {
    appPassword: string
    appPasswordName: string
    loading: boolean
    onContinue: () => void
  }

  let {
    appPassword,
    appPasswordName,
    loading,
    onContinue,
  }: Props = $props()

  let copied = $state(false)
  let acknowledged = $state(false)

  function copyPassword() {
    navigator.clipboard.writeText(appPassword)
    copied = true
  }
</script>

<div class="step-content">
  <h2>{$_('registerPasskey.appPassword.title')}</h2>
  <p>{$_('registerPasskey.appPassword.desc')}</p>

  <div class="warning-box">
    <strong>{$_('registerPasskey.appPassword.warning')}</strong>
  </div>

  <div class="app-password-display">
    <div class="app-password-label">
      {$_('registerPasskey.appPassword.label')}: <strong>{appPasswordName}</strong>
    </div>
    <code class="app-password-code">{appPassword}</code>
    <button type="button" class="copy-btn" onclick={copyPassword}>
      {copied ? $_('common.copied') : $_('common.copyToClipboard')}
    </button>
  </div>

  <label class="checkbox-label">
    <input type="checkbox" bind:checked={acknowledged} />
    <span>{$_('registerPasskey.appPassword.saved')}</span>
  </label>

  <div class="button-row">
    <button onclick={onContinue} disabled={!acknowledged || loading}>
      {loading ? $_('common.continue') : $_('registerPasskey.appPassword.continue')}
    </button>
  </div>
</div>
