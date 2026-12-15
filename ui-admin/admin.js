// oci-cache の管理画面（REQ-0068）。依存を持たない（単一実行ファイルへ
// 埋め込むため / REQ-0043）。拒否リストの一覧・登録・解除を、管理用
// トークン（REQ-0064）を付けて /admin/api/denylist へ送る。
//
// トークンは入力欄の値をそのまま使い、localStorage などへは保存しない。
// DOM へは textContent だけで書き込み、登録内容（利用者が決めた文字列）が
// HTML として解釈されないようにする。

const API = "/admin/api/denylist";

const tokenInput = document.querySelector('[data-role="admin-token"]');
const message = document.querySelector('[data-role="admin-message"]');
const table = document.querySelector('[data-role="denylist-table"]');
const empty = document.querySelector('[data-role="denylist-empty"]');
const rows = document.querySelector('[data-role="denylist-rows"]');
const form = document.querySelector('[data-role="denylist-form"]');
const reloadButton = document.querySelector('[data-role="denylist-reload"]');

function setMessage(text) {
  message.textContent = text;
}

async function api(method, url, body) {
  const headers = { Authorization: `Bearer ${tokenInput.value}` };
  const init = { method, headers };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const response = await fetch(url, init);
  if (response.status === 401) {
    throw new Error("管理用トークンが正しくありません");
  }
  if (!response.ok) {
    let detail = "";
    try {
      detail = (await response.json()).error || "";
    } catch (_) {
      // 本文が JSON でなければ状態番号だけを示す
    }
    throw new Error(detail || `失敗しました（HTTP ${response.status}）`);
  }
  return response;
}

function cell(text) {
  const td = document.createElement("td");
  td.textContent = text;
  return td;
}

function renderRow(entry) {
  const tr = document.createElement("tr");
  tr.append(
    cell(entry.kind === "digest" ? "ダイジェスト" : "リポジトリ"),
    cell(entry.value),
    cell(entry.reason),
    cell(new Date(entry.registered_at * 1000).toLocaleString()),
  );
  const action = document.createElement("td");
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "解除";
  button.addEventListener("click", () => removeEntry(entry, button));
  action.append(button);
  tr.append(action);
  return tr;
}

// 一覧を読み込む。成否を返し、失敗した時はその理由を画面に残す。
async function reload() {
  setMessage("読み込み中...");
  try {
    const entries = await (await api("GET", API)).json();
    rows.replaceChildren(...entries.map(renderRow));
    table.hidden = entries.length === 0;
    empty.hidden = entries.length !== 0;
    setMessage("");
    return true;
  } catch (err) {
    setMessage(err.message);
    return false;
  }
}

// 登録・解除そのものは成功したが、一覧の更新に失敗した時の表示。成功の通知で
// 一覧更新のエラーを上書きしない。「一覧を読み込む」で回復できる。
function setReloadFailedMessage(done) {
  setMessage(`${done}ただし一覧の更新に失敗しました（${message.textContent}）。「一覧を読み込む」で再試行してください。`);
}

async function removeEntry(entry, button) {
  if (!window.confirm(`拒否を解除します。${entry.value}`)) return;
  button.disabled = true;
  try {
    const query = new URLSearchParams({ kind: entry.kind, value: entry.value });
    await api("DELETE", `${API}?${query}`);
  } catch (err) {
    button.disabled = false;
    setMessage(err.message);
    return;
  }
  if (!(await reload())) {
    // 一覧が古いまま残るので、同じ行を操作できる状態に戻す（解除済みなら 404）
    button.disabled = false;
    setReloadFailedMessage("解除しました。");
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const kind = form.querySelector('[data-role="denylist-kind"]').value;
  const valueInput = form.querySelector('[data-role="denylist-value"]');
  const reasonInput = form.querySelector('[data-role="denylist-reason"]');
  try {
    await api("POST", API, {
      kind,
      value: valueInput.value.trim(),
      reason: reasonInput.value,
    });
    valueInput.value = "";
    reasonInput.value = "";
  } catch (err) {
    setMessage(err.message);
    return;
  }
  if (await reload()) {
    setMessage("登録しました。この時点から配信されません。");
  } else {
    setReloadFailedMessage("登録しました。この時点から配信されません。");
  }
});

reloadButton.addEventListener("click", reload);
