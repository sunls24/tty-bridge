const DEFAULT_HUB = 'http://127.0.0.1:17654';

async function loadSettings() {
  const data = await chrome.storage.local.get(['hubUrl', 'token']);
  return {
    hubUrl: (data.hubUrl || DEFAULT_HUB).replace(/\/+$/, ''),
    token: (data.token || '').trim()
  };
}

function notify(title, message) {
  chrome.notifications.create({
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon128.png'),
    title,
    message
  });
}

function isSameOriginGuac(tabURL, targetURL) {
  try {
    const src = new URL(tabURL);
    const dst = new URL(targetURL);
    if (src.protocol !== 'http:' && src.protocol !== 'https:') return false;
    if (dst.origin !== src.origin) return false;
    if (!dst.pathname.includes('/guacamole')) return false;
    return dst.search.includes('token=') || dst.hash.includes('token=');
  } catch (_) {
    return false;
  }
}

async function handleGuacOpen(targetURL) {
  const { hubUrl, token } = await loadSettings();
  if (!token) {
    chrome.tabs.create({ url: targetURL });
    notify('tty-bridge 未配置', '未填 Token，已按原网页打开');
    return;
  }

  let mode = 'bridge';
  try {
    const res = await fetch(`${hubUrl}/api/v1/mode`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(800)
    });
    if (res.status === 401 || res.status === 403) {
      notify('tty-bridge 鉴权失败', 'Token 无效，已按原网页打开');
      chrome.tabs.create({ url: targetURL });
      return;
    }
    if (!res.ok) {
      chrome.tabs.create({ url: targetURL });
      return;
    }
    const body = await res.json();
    mode = body.mode || 'bridge';
  } catch (_) {
    chrome.tabs.create({ url: targetURL });
    return;
  }

  if (mode === 'passthrough') {
    chrome.tabs.create({ url: targetURL });
    return;
  }

  let cookieHeader = '';
  try {
    const cookies = await chrome.cookies.getAll({ url: targetURL });
    cookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join('; ');
  } catch (_) {}

  try {
    const res = await fetch(`${hubUrl}/api/v1/sessions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`
      },
      body: JSON.stringify({
        proto: 'guac',
        url: targetURL,
        cookie: cookieHeader
      })
    });
    const text = await res.text();
    if (!res.ok) {
      let msg = text;
      try {
        const j = JSON.parse(text);
        if (j.error) msg = j.error;
      } catch (_) {}
      notify('tty-bridge 连接失败', msg.slice(0, 180));
      return;
    }
    const meta = JSON.parse(text);
    notify('tty-bridge 已接入', `${meta.id} · ${meta.title || meta.host}`);
  } catch (err) {
    notify('tty-bridge 请求异常', String(err).slice(0, 180));
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === 'guac_open' && typeof msg.url === 'string') {
    if (!sender || !sender.tab || !isSameOriginGuac(sender.tab.url, msg.url)) {
      sendResponse({ ok: false, error: 'invalid request' });
      return;
    }
    handleGuacOpen(msg.url)
      .then(() => sendResponse({ ok: true }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
});
