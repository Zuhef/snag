<script lang="ts">
  import { confirmer } from '../lib/confirm.svelte';
  import Modal from './Modal.svelte';
</script>

<Modal open={confirmer.current !== null} title={confirmer.current?.title ?? ''} size="narrow" onclose={() => confirmer.answer(false)}>
  <p class="msg">{confirmer.current?.message ?? ''}</p>
  {#snippet footer()}
    <button type="button" class="btn" onclick={() => confirmer.answer(false)}>Cancel</button>
    <button
      type="button"
      class="btn {confirmer.current?.danger ? 'danger-solid' : 'primary'}"
      data-testid="confirm-ok"
      onclick={() => confirmer.answer(true)}>{confirmer.current?.confirmLabel ?? 'Confirm'}</button
    >
  {/snippet}
</Modal>

<style>
  .msg {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
</style>
