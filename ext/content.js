(() => {
  function isGuacClientURL(raw) {
    try {
      const u = new URL(raw, location.href);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
      if (u.origin !== location.origin) return false;
      if (!u.pathname.includes('/guacamole')) return false;
      return u.search.includes('token=') || u.hash.includes('token=');
    } catch (_) {
      return false;
    }
  }

  document.addEventListener('click', (ev) => {
    if (ev.button !== 0) return;
    const el = ev.target && ev.target.closest ? ev.target.closest('a[href]') : null;
    if (!el) return;
    const href = el.getAttribute('href');
    if (!href || !isGuacClientURL(href)) return;

    ev.preventDefault();
    ev.stopImmediatePropagation();

    const fullURL = new URL(href, location.href).href;
    chrome.runtime.sendMessage({ type: 'guac_open', url: fullURL });
  }, true);
})();
