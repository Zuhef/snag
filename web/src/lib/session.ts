// The session key. Browsers send the snag_session cookie to every port of
// 127.0.0.1, so other local services receive it; the API therefore also
// wants a second secret that only this origin holds. GET /auth puts it in
// the redirect's fragment (#session_key=...), which never leaves the
// browser. It is kept in localStorage, which browsers scope by port, so
// that other tabs of the dashboard can use it too.

const PARAM = 'session_key';
const STORE = 'snag.session_key';

/** The header REST requests carry the key in. */
export const SESSION_KEY_HEADER = 'X-Snag-Session-Key';
/** The query parameter of the WebSocket upgrade, which cannot carry headers. */
export const SESSION_KEY_PARAM = PARAM;

let memoryKey = '';

/**
 * Moves a session key from the address bar's fragment into storage and
 * removes it from the URL (and the history entry). Run before the app
 * reads location.hash.
 */
export function adoptSessionKey(): void {
  const prefix = `#${PARAM}=`;
  if (!location.hash.startsWith(prefix)) return;
  const key = location.hash.slice(prefix.length);
  history.replaceState(history.state, '', location.pathname + location.search);
  if (!/^[A-Za-z0-9_-]{1,256}$/.test(key)) return;
  memoryKey = key;
  try {
    localStorage.setItem(STORE, key);
  } catch {
    // Storage disabled: this tab keeps the key in memory.
  }
}

/** The session key, or '' when this browser has none. */
export function sessionKey(): string {
  try {
    // Another tab's newer login replaces the cookie and the stored key
    // together, so the stored key wins over this tab's copy. The copy
    // keeps this tab working if the storage is cleared.
    const stored = localStorage.getItem(STORE);
    if (stored) memoryKey = stored;
  } catch {
    // Storage disabled: use this tab's copy.
  }
  return memoryKey;
}
