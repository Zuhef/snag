<script lang="ts">
  import type { Snippet } from 'svelte';
  import { uid } from '../lib/util';

  interface Props {
    open: boolean;
    title: string;
    size?: '' | 'narrow' | 'wide';
    onclose: () => void;
    children: Snippet;
    footer?: Snippet;
    /** Rendered next to the title. */
    headerExtra?: Snippet;
  }

  let { open, title, size = '', onclose, children, footer, headerExtra }: Props = $props();
  let dlg: HTMLDialogElement | undefined = $state();
  const titleId = uid('dlg');

  $effect(() => {
    if (!dlg) return;
    if (open && !dlg.open) dlg.showModal();
    else if (!open && dlg.open) dlg.close();
  });

  function closed() {
    if (open) onclose();
  }
</script>

<dialog bind:this={dlg} class="modal {size}" aria-labelledby={titleId} onclose={closed}>
  {#if open}
    <div class="modal-inner">
      <header class="modal-head">
        <h2 id={titleId}>{title}</h2>
        <div class="head-right">
          {#if headerExtra}{@render headerExtra()}{/if}
          <button type="button" class="btn ghost icon" aria-label="Close dialog" onclick={onclose}>✕</button>
        </div>
      </header>
      <div class="modal-body">
        {@render children()}
      </div>
      {#if footer}
        <footer class="modal-foot">{@render footer()}</footer>
      {/if}
    </div>
  {/if}
</dialog>

<style>
  .head-right {
    display: flex;
    align-items: center;
    gap: var(--s2);
  }
</style>
