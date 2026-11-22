<script lang="ts">
  import { _ } from '../i18n'

  interface Props {
    passkeyName: string
    loading: boolean
    error: string | null
    onPasskeyNameChange: (name: string) => void
    onRegister: () => void
  }

  let {
    passkeyName,
    loading,
    error,
    onPasskeyNameChange,
    onRegister,
  }: Props = $props()
</script>

<div class="step-content">
  <h2>{$_('registerPasskey.passkeySetup.title')}</h2>
  <p>{$_('registerPasskey.passkeySetup.desc')}</p>

  {#if error}
    <div class="message error">
      {error}
    </div>
  {/if}

  <div class="field">
    <label for="passkey-name">{$_('registerPasskey.passkeySetup.nameLabel')}</label>
    <input
      id="passkey-name"
      type="text"
      placeholder={$_('registerPasskey.passkeyNamePlaceholder')}
      value={passkeyName}
      oninput={(e) => onPasskeyNameChange((e.target as HTMLInputElement).value)}
      disabled={loading}
    />
    <p class="hint">{$_('registerPasskey.passkeySetup.nameHint')}</p>
  </div>

  <div class="passkey-section">
    <p>{$_('registerPasskey.passkeySetup.instructions')}</p>
    <button class="primary" onclick={onRegister} disabled={loading}>
      {loading ? $_('registerPasskey.passkeySetup.registering') : $_('registerPasskey.passkeySetup.register')}
    </button>
  </div>
</div>
