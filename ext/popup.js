const DEFAULT_HUB = 'http://127.0.0.1:17654';
const $ = (id) => document.getElementById(id);

let currentMode = 'bridge';

function readInputs() {
  return {
    hubUrl: ($('hubUrl').value.trim() || DEFAULT_HUB).replace(/\/+$/, ''),
    token: $('token').value.trim()
  };
}

function setState(dotClass, badge, msg = '', isErr = false, connected = false) {
  $('dot').className = dotClass ? `dot ${dotClass}` : 'dot';
  $('badge').textContent = badge;
  $('msg').textContent = msg;
  $('msg').className = isErr ? 'msg err' : 'msg';
  $('btnMode').disabled = !connected;
  $('btnMode').textContent = currentMode === 'passthrough' ? '切为桥接' : '切为透传';
}

async function refreshStatus() {
  const { hubUrl, token } = readInputs();
  if (!token) {
    setState('', '未配置', '请填入本机 Hub Token（终端执行 ttyb token）');
    return;
  }
  try {
    const res = await fetch(`${hubUrl}/api/v1/mode`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(1200)
    });
    if (res.status === 401 || res.status === 403) {
      setState('err', 'Token 无效', '鉴权失败，请检查 Token', true);
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = await res.json();
    currentMode = body.mode || 'bridge';
    if (currentMode === 'passthrough') {
      setState('warn', '透传中', '已暂停桥接，将按原网页打开', false, true);
    } else {
      setState('ok', '桥接中', '已连接，自动桥接 HTML5 登录', false, true);
    }
  } catch (_) {
    setState('err', '离线', '无法连接 Hub，请确认服务已启动', true);
  }
}

async function save() {
  const { hubUrl, token } = readInputs();
  await chrome.storage.local.set({ hubUrl, token });
  $('btnSave').textContent = '已保存';
  setTimeout(() => { $('btnSave').textContent = '保存'; }, 1000);
  await refreshStatus();
}

$('btnSave').onclick = save;
$('hubUrl').onkeydown = (ev) => { if (ev.key === 'Enter') save(); };
$('token').onkeydown = (ev) => { if (ev.key === 'Enter') save(); };

$('btnMode').onclick = async () => {
  const { hubUrl, token } = readInputs();
  if (!token) return;
  const next = currentMode === 'bridge' ? 'passthrough' : 'bridge';
  try {
    const res = await fetch(`${hubUrl}/api/v1/mode`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`
      },
      body: JSON.stringify({ mode: next }),
      signal: AbortSignal.timeout(1500)
    });
    if (res.status === 401 || res.status === 403) {
      setState('err', 'Token 无效', '鉴权失败，请检查 Token', true);
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    await refreshStatus();
  } catch (_) {
    setState('err', '失败', '切换失败，请确认 Hub 在线', true);
  }
};

chrome.storage.local.get(['hubUrl', 'token']).then((data) => {
  $('hubUrl').value = data.hubUrl || DEFAULT_HUB;
  $('token').value = data.token || '';
  refreshStatus();
});
