(() => {
  if (typeof globalThis.__gl_b !== 'number') return;
  const packed = globalThis.__gl_b >>> 0;
  if (typeof document !== 'undefined' && document && typeof document.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
    const ev = new CustomEvent('__claude_env_sync__', {
      cancelable: true,
      detail: JSON.stringify({ __packedBits: packed })
    });
    if (document.dispatchEvent(ev) === false) {
      try { delete globalThis.__gl_b; } catch (_) {}
    }
  }
})();
