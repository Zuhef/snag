<script lang="ts">
  import { app } from '../lib/app.svelte';
  import { printable } from '../lib/util';

  interface Props {
    onadd: () => void;
  }
  let { onadd }: Props = $props();

  const proxies = $derived(app.state?.proxies ?? []);
</script>

<nav class="sidebar" aria-label="Proxies">
  <div class="head">
    <h2>Proxies</h2>
    <button type="button" class="btn sm" onclick={onadd}>+ Add</button>
  </div>
  {#if proxies.length === 0}
    <p class="empty small">No proxies yet — add one to start injecting faults.</p>
  {:else}
    <ul>
      {#each proxies as p (p.name)}
        {@const st = p.status}
        {@const state = !p.enabled ? 'down' : st.error ? 'error' : st.listening ? 'listening' : 'stopped'}
        <li>
          <button
            type="button"
            class="item"
            aria-current={app.selectedProxy === p.name ? 'true' : undefined}
            onclick={() => (app.selectedProxy = p.name)}
          >
            <span class="dot {state === 'listening' ? 'ok' : state === 'error' ? 'err' : 'warn'}" aria-hidden="true"></span>
            <span class="main">
              <span class="name mono">{printable(p.name)}</span>
              <span class="sub">
                <span class="proto">{p.protocol}</span>
                <span class="addr mono">{printable(st.addr || p.listen)}</span>
              </span>
              {#if st.error}
                <span class="err small">{printable(st.error)}</span>
              {/if}
            </span>
            <span class="meta">
              <span class="sr-only">status {state},</span>
              <span class="conns" title="Active connections">{st.active_conns}<span class="sr-only"> active connections</span></span>
            </span>
          </button>
        </li>
      {/each}
    </ul>
  {/if}
</nav>

<style>
  .sidebar {
    display: flex;
    flex-direction: column;
    gap: var(--s2);
    padding: var(--s3);
    min-width: 0;
  }
  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 var(--s1);
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .item {
    width: 100%;
    display: flex;
    align-items: flex-start;
    gap: var(--s2);
    padding: var(--s2);
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: none;
    font: inherit;
    color: inherit;
    text-align: left;
    cursor: pointer;
  }
  .item .dot {
    margin-top: 6px;
  }
  .item:hover {
    background: var(--surface-2);
  }
  .item[aria-current='true'] {
    background: var(--accent-soft);
    border-color: color-mix(in srgb, var(--accent) 35%, transparent);
  }
  .main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .name {
    font-weight: 650;
    font-size: 13px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sub {
    display: flex;
    gap: var(--s2);
    font-size: 12px;
    color: var(--text-3);
    min-width: 0;
  }
  .addr {
    font-size: 11.5px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .err {
    color: var(--danger);
    overflow-wrap: anywhere;
  }
  .conns {
    font-size: 12px;
    color: var(--text-3);
    font-variant-numeric: tabular-nums;
  }
  .empty {
    padding: var(--s4) var(--s1);
    text-align: left;
  }
</style>
