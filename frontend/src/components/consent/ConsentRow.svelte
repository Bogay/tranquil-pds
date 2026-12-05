<script lang="ts">
  import type { Snippet } from 'svelte'
  import { _ } from '../../lib/i18n'

  interface Props {
    name: string
    tag?: string
    literal?: boolean
    description?: string
    notes?: readonly string[]
    required?: boolean
    checked: boolean
    disabled: boolean
    onToggle: () => void
    children?: Snippet
  }

  let {
    name,
    tag,
    literal = false,
    description,
    notes = [],
    required = false,
    checked,
    disabled,
    onToggle,
    children,
  }: Props = $props()

  const inputId = $props.id()
</script>

<div class="consent-row" class:off={!checked}>
  <input id={inputId} type="checkbox" {checked} {disabled} onchange={onToggle} />
  <div class="consent-row-text">
    <label class="consent-row-label" for={inputId}>
      <span class="consent-row-line" class:literal>
        <span class="consent-row-name">{#each literal ? name.split('.') : [name] as part, i}{#if i > 0}.<wbr />{/if}{part}{/each}</span>
        {#if tag}<span class="consent-row-tag">{tag}</span>{/if}
        {#if required}<span class="consent-row-tag required">{$_('oauth.consent.required')}</span>{/if}
      </span>
      {#if description}<span class="consent-row-description">{description}</span>{/if}
      {#each notes as note}<span class="consent-row-note">{note}</span>{/each}
    </label>
    {@render children?.()}
  </div>
</div>
