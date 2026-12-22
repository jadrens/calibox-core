// manage localStorage

const StorageKey = 'calibox.dashboard';
const LegacyStorageKey = 'yacd.metacubex.one';

function loadState() {
  try {
    const serialized = localStorage.getItem(StorageKey) ?? localStorage.getItem(LegacyStorageKey);
    if (!serialized) return undefined;
    return JSON.parse(serialized);
  } catch (err) {
    return undefined;
  }
}

function saveState(state: unknown) {
  try {
    const serialized = JSON.stringify(state);
    localStorage.setItem(StorageKey, serialized);
  } catch (err) {
    // ignore
  }
}

function clearState() {
  try {
    localStorage.removeItem(StorageKey);
    localStorage.removeItem(LegacyStorageKey);
  } catch (err) {
    // ignore
  }
}

export { loadState, saveState, clearState };
