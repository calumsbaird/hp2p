// The vault: saved pairings, invites and the group hold private keys.
// They're kept in localStorage encrypted with AES-GCM under a key that WebCrypto made
// non-extractable and IndexedDB keeps, so a copy of localStorage (a backup, a sync, a
// script that dumps it) gets ciphertext, and not even this page's own script can read the
// key out. Where IndexedDB or WebCrypto aren't there (some private windows, plain HTTP on
// another host) it falls back to plain localStorage, as before, and says so.
export const STORE = "hp2p.pairings"; // plain JSON: only where the vault can't be used
export const INVITE_STORE = "hp2p.invites";
export const GROUP_STORE = "hp2p.group";
const SEALED = { [STORE]: "hp2p.vault.pairings", [INVITE_STORE]: "hp2p.vault.invites", [GROUP_STORE]: "hp2p.vault.group" };
let vaultKey = null;
let log = () => {};
/** Whether saved data is encrypted here, and whether some of it couldn't be decrypted. */
export const vault = { sealed: false, unreadable: false };
// In slices: a group's state is too big to spread into one call.
const b64 = (u8) => {
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
function idb(mode, fn) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("hp2p", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction("keys", mode);
      const req = fn(tx.objectStore("keys"));
      tx.oncomplete = () => (open.result.close(), resolve(req.result));
      tx.onerror = () => (open.result.close(), reject(tx.error));
    };
  });
}
async function makeKey() {
  try {
    if (!globalThis.indexedDB || !crypto?.subtle) return null;
    let key = await idb("readonly", (s) => s.get("vault"));
    if (!key) {
      key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      await idb("readwrite", (s) => s.put(key, "vault"));
      key = await idb("readonly", (s) => s.get("vault")); // make sure it really was kept
    }
    return key ?? null;
  } catch {
    return null;
  }
}
export async function sealedRead(store) {
  if (vaultKey) {
    const blob = localStorage.getItem(SEALED[store]);
    if (blob) {
      try {
        const { iv, ct } = JSON.parse(blob);
        const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, vaultKey, unb64(ct));
        return JSON.parse(new TextDecoder().decode(pt));
      } catch {
        // Keep the blob aside rather than let the next save write over it: it may yet be
        // readable with the key it was sealed under (a restored profile, say).
        const aside = `${SEALED[store]}.unreadable`;
        if (!localStorage.getItem(aside)) localStorage.setItem(aside, blob);
        vault.unreadable = true;
        log(`saved data couldn't be decrypted here (the browser's key store was cleared?); kept it aside as ${aside}`);
        return [];
      }
    }
  }
  try {
    return JSON.parse(localStorage.getItem(store) ?? "[]");
  } catch {
    return [];
  }
}
const writes = {};
export function sealedWrite(store, value) {
  // Writes go in order, so a slow encryption never lands after a newer one.
  writes[store] = (writes[store] ?? Promise.resolve()).then(async () => {
    if (vaultKey) {
      try {
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, vaultKey, new TextEncoder().encode(JSON.stringify(value)));
        localStorage.setItem(SEALED[store], JSON.stringify({ v: 1, iv: b64(iv), ct: b64(new Uint8Array(ct)) }));
        localStorage.removeItem(store); // a plain copy from before the vault
        return;
      } catch {}
    }
    localStorage.setItem(store, JSON.stringify(value));
  });
  return writes[store];
}

/** Opens the key store once, before the first read. `logFn` gets a line for the event log. */
export async function openVault(logFn) {
  if (logFn) log = logFn;
  vaultKey = await makeKey();
  vault.sealed = !!vaultKey;
  return vault;
}
