// oci-cache の管理画面（REQ-0068 / REQ-0073）。依存を持たない（単一実行
// ファイルへ埋め込むため / REQ-0043）。拒否リストの一覧・登録・解除を、管理用
// トークン（REQ-0064）を付けて /admin/api/denylist へ送る。拒否するタグは、
// /admin/api/images が返すキャッシュ済みのイメージとタグから選ぶ。
//
// トークンは入力欄の値をそのまま使い、localStorage などへは保存しない。
// DOM へは textContent だけで書き込み、登録内容（利用者が決めた文字列）が
// HTML として解釈されないようにする。

const API = "/admin/api/denylist";
const IMAGES_API = "/admin/api/images";

const tokenInput = document.querySelector('[data-role="admin-token"]');
const message = document.querySelector('[data-role="admin-message"]');
const table = document.querySelector('[data-role="denylist-table"]');
const empty = document.querySelector('[data-role="denylist-empty"]');
const rows = document.querySelector('[data-role="denylist-rows"]');
const form = document.querySelector('[data-role="denylist-form"]');
const reloadButton = document.querySelector('[data-role="denylist-reload"]');
const repositorySelect = document.querySelector('[data-role="image-repository"]');
const tagList = document.querySelector('[data-role="image-tags"]');
const imageEmpty = document.querySelector('[data-role="image-empty"]');
const includeLayers = document.querySelector('[data-role="image-include-layers"]');
const imageReason = document.querySelector('[data-role="image-reason"]');
const imageDenyButton = document.querySelector('[data-role="image-deny"]');

// 最後に読み込んだ、キャッシュ済みのイメージとタグ
let images = [];

const KIND_LABELS = { tag: "タグ", repository: "リポジトリ", digest: "ダイジェスト" };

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
    let registered = false;
    try {
      const failure = await response.json();
      detail = failure.error || "";
      registered = failure.registered === true;
    } catch (_) {
      // 本文が JSON でなければ状態番号だけを示す
    }
    const error = new Error(detail || `失敗しました（HTTP ${response.status}）`);
    error.registered = registered;
    throw error;
  }
  return response;
}

function cell(text) {
  const td = document.createElement("td");
  td.textContent = text;
  return td;
}

function renderRow(entry, derivedCount) {
  const tr = document.createElement("tr");
  const target = cell(entry.value);
  if (entry.kind === "tag" || entry.kind === "repository") {
    // 導出したダイジェストは個別には並べず、件数だけを示す（解除は由来の単位）
    target.append(document.createElement("br"));
    const note = document.createElement("small");
    note.textContent = `関連するダイジェスト ${derivedCount} 件も止めています${
      entry.include_layers ? "（config と層を含む）" : ""
    }`;
    target.append(note);
    // REQ-0102: 取得か拒否への追加が終わっていないマニフェストがあると、止め切れていない。
    if (entry.pending_manifests?.length) {
      const pending = document.createElement("small");
      pending.textContent = `未完了のマニフェスト ${entry.pending_manifests.length} 件（止め切れていない可能性があります）`;
      target.append(document.createElement("br"), pending);
    }
    // REQ-0101: 読めないタグの記録がある間は、導出し切れていない。
    if (entry.unreadable_tag_records) {
      const unreadable = document.createElement("small");
      unreadable.textContent = "読めないタグの記録があります（止め切れていない可能性があります）";
      target.append(document.createElement("br"), unreadable);
    }
  }
  tr.append(
    cell(KIND_LABELS[entry.kind] || entry.kind),
    target,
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

// REQ-0072 / REQ-0093: タグ・リポジトリの拒否に由来するだけのダイジェスト
// （manual が false）は、由来を解除すれば外れるので、一覧には並べない。
function visibleEntries(entries) {
  return entries.filter((entry) => entry.kind !== "digest" || entry.manual);
}

function derivedCountOf(entries, tagValue) {
  return entries.filter(
    (e) => e.kind === "digest" && e.sources.includes(tagValue),
  ).length;
}

// キャッシュ済みのイメージ一覧を読み込み、選択欄を作り直す。
async function loadImages() {
  images = await (await api("GET", IMAGES_API)).json();
  const previous = repositorySelect.value;
  const repositories = [...new Set(images.map((i) => i.repository))].sort();
  repositorySelect.replaceChildren(
    ...repositories.map((name) => {
      const option = document.createElement("option");
      option.value = name;
      option.textContent = name;
      return option;
    }),
  );
  if (repositories.includes(previous)) repositorySelect.value = previous;
  imageEmpty.hidden = repositories.length !== 0;
  renderTags();
}

function renderTags() {
  const tags = images
    .filter((i) => i.repository === repositorySelect.value)
    .sort((a, b) => a.tag.localeCompare(b.tag));
  tagList.replaceChildren(
    ...tags.map((image) => {
      const label = document.createElement("label");
      const box = document.createElement("input");
      box.type = "checkbox";
      box.value = image.tag;
      label.append(box, ` ${image.tag}`);
      if (image.denied) {
        const note = document.createElement("small");
        // 拒否中でも選べる。登録し直すと、「config と層も止める」の指定を後から
        // 加えられる（解除して配信が再開される間を作らずに済む）。
        note.textContent = "（拒否中。選ぶと登録し直します）";
        label.append(note);
      }
      label.append(" ");
      return label;
    }),
  );
}

// 一覧を読み込む。成否を返し、失敗した時はその理由を画面に残す。
async function reload() {
  setMessage("読み込み中...");
  try {
    const entries = await (await api("GET", API)).json();
    const shown = visibleEntries(entries);
    rows.replaceChildren(
      ...shown.map((entry) => renderRow(entry, derivedCountOf(entries, entry.value))),
    );
    table.hidden = shown.length === 0;
    empty.hidden = shown.length !== 0;
    await loadImages();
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
  // 直接登録と由来を兼ねるダイジェストは、直接登録の分だけが外れ、由来の拒否が
  // 続く間は止まったままになる。操作の前に知らせる。由来のうち `:` を含むものが
  // タグ、含まないものがリポジトリ参照。
  const alsoBy =
    entry.kind === "digest" && entry.sources.length > 0
      ? `\nこのダイジェストは次の${
          entry.sources.every((s) => s.includes(":")) ? "タグ" : "タグ・リポジトリ"
        }の拒否にも由来するため、拒否は続きます: ${entry.sources.join(", ")}`
      : "";
  if (!window.confirm(`拒否を解除します。${entry.value}${alsoBy}`)) return;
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
  const layersInput = form.querySelector('[data-role="denylist-include-layers"]');
  try {
    await api("POST", API, {
      kind,
      value: valueInput.value.trim(),
      reason: reasonInput.value,
      include_layers: kind === "repository" && layersInput.checked,
    });
    valueInput.value = "";
    reasonInput.value = "";
    layersInput.checked = false;
  } catch (err) {
    const failure = err.registered
      ? `拒否リストには登録されています（登録した名前の拒否は有効です）。ただし、${
          kind === "repository" && layersInput.checked ? "config と層を含む" : ""
        }対象の内容は、まだすべて止まっていない可能性があります: ${err.message}`
      : err.message;
    // リポジトリの拒否は、導出し切れず失敗と応答しても登録されていることがある
    // ので、一覧を更新してから理由を示す。
    await reload();
    setMessage(failure);
    return;
  }
  if (await reload()) {
    setMessage("登録しました。この時点から配信されません。");
  } else {
    setReloadFailedMessage("登録しました。この時点から配信されません。");
  }
});

reloadButton.addEventListener("click", reload);

// REQ-0073: 選んだタグを拒否する。タグごとに登録し、失敗したものは理由を示す。
imageDenyButton.addEventListener("click", async () => {
  const repository = repositorySelect.value;
  const selected = [...tagList.querySelectorAll("input:checked")].map((b) => b.value);
  if (!repository || selected.length === 0) {
    setMessage("拒否するタグを選んでください");
    return;
  }
  // 理由と「config と層も止める」は、最初の await より前に取り出す。処理の途中で
  // 同じ操作がもう一度始まっても、先に終わった側が欄を空にして、後続のタグへ空の
  // 理由が送られないようにする。
  const layers = includeLayers.checked;
  const reason = imageReason.value;
  const summary = `${selected.map((t) => `${repository}:${t}`).join("\n")}${
    layers ? "\n（config と層も止めます）" : ""
  }`;
  if (!window.confirm(`次のタグを拒否します。\n${summary}`)) return;

  const failures = [];
  // 登録は済んだが一部を加えられなかったものは、止め終えた件数と分けて示す。
  const partial = [];
  for (const tag of selected) {
    try {
      await api("POST", API, {
        kind: "tag",
        value: `${repository}:${tag}`,
        reason,
        include_layers: layers,
      });
    } catch (err) {
      (err.registered ? partial : failures).push(`${tag}: ${err.message}`);
    }
  }
  imageReason.value = "";
  const completed = selected.length - failures.length - partial.length;
  const done = completed ? `${completed} 件を拒否しました。この時点から配信されません。` : "";
  const failed = [
    partial.length
      ? `${partial.length} 件はタグ名の拒否を登録しましたが、${
          layers ? "config と層を含む" : ""
        }対象の内容はまだすべて止まっていない可能性があります: ${partial.join(" / ")}`
      : "",
    failures.length ? `失敗: ${failures.join(" / ")}` : "",
  ]
    .filter(Boolean)
    .join(" ");
  if (await reload()) {
    setMessage([done, failed].filter(Boolean).join(" "));
  } else {
    setReloadFailedMessage(`${done}${failed}`);
  }
});

repositorySelect.addEventListener("change", renderTags);
