<script lang="ts">
  import { app } from '../lib/app.svelte';
</script>

<div class="toasts" role="status" aria-live="polite">
  {#each app.toasts as t (t.id)}
    <div class="toast {t.kind}">
      <span class="text">{t.text}</span>
      <button type="button" class="btn ghost sm" aria-label="Dismiss notification" onclick={() => app.dismissToast(t.id)}>✕</button>
    </div>
  {/each}
</div>

<style>
  .toasts {
    position: fixed;
    right: var(--s4);
    bottom: var(--s4);
    display: flex;
    flex-direction: column;
    gap: var(--s2);
    z-index: 50;
    max-width: min(420px, calc(100vw - 32px));
  }
  .toast {
    display: flex;
    align-items: flex-start;
    gap: var(--s2);
    padding: var(--s2) var(--s2) var(--s2) var(--s3);
    border-radius: var(--radius);
    background: var(--surface);
    border: 1px solid var(--border);
    box-shadow: var(--shadow-lg);
  }
  .toast.error {
    border-color: var(--danger);
    color: var(--danger);
  }
  .text {
    flex: 1;
    padding-top: 3px;
    overflow-wrap: anywhere;
  }
</style>
