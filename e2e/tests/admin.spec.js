// 管理画面（ui-admin/）の操作を、本物の oci-cache 実行ファイルに対して通す
// （REQ-0068 / 0069 〜 0073。Issue 26）。
//
// どのテストも、止めた後にクライアント向けの待ち受けで取得が 403 になることを
// 確かめる。リポジトリ名はテストごと・繰り返しごとに別にし、同じサーバを共有しても衝突させない。
const { test, expect } = require("@playwright/test");
const { buildImage } = require("../support/image");

const CLIENT = () => process.env.E2E_CLIENT_URL;
const ADMIN = () => process.env.E2E_ADMIN_URL;
const TOKEN = () => process.env.E2E_ADMIN_TOKEN;

/** 同じサーバへ同じテストを繰り返し流しても拒否状態が残って衝突しないよう、リポジトリ名を一意にする。 */
function uniqueRepo(base) {
  const { repeatEachIndex, retry } = test.info();
  return `${base}-r${repeatEachIndex}-t${retry}`;
}

const status = async (url) => (await fetch(url)).status;
const manifestUrl = (repo, ref) => `${CLIENT()}/v2/${repo}/manifests/${ref}?ns=docker.io`;
const blobUrl = (repo, digest) => `${CLIENT()}/v2/${repo}/blobs/${digest}?ns=docker.io`;

/** クライアント向けの待ち受けへ要求してキャッシュを温め、イメージの内容を返す。 */
async function warm(repo, tag) {
  const image = buildImage(repo, tag);
  expect(await status(manifestUrl(repo, tag))).toBe(200);
  expect(await status(blobUrl(repo, image.configDigest))).toBe(200);
  expect(await status(blobUrl(repo, image.layerDigest))).toBe(200);
  return image;
}

/** トークンを入力して一覧を読み込み、対象のイメージを選ぶ。 */
async function openAdmin(page, repo) {
  await page.goto(`${ADMIN()}/`);
  await page.getByLabel("トークン").fill(TOKEN());
  await page.getByRole("button", { name: "一覧を読み込む" }).click();
  await expect(page.locator('[data-role="image-repository"] option', { hasText: repo })).toHaveCount(1);
  await page.locator('[data-role="image-repository"]').selectOption(repo);
}

/** 確認ダイアログを受け入れ、文面を記録する。 */
function acceptDialogs(page) {
  const messages = [];
  page.on("dialog", async (dialog) => {
    messages.push(dialog.message());
    await dialog.accept();
  });
  return messages;
}

const tagCheckbox = (page, tag) => page.locator('[data-role="image-tags"] input[value="' + tag + '"]');
const row = (page, text) => page.locator('[data-role="denylist-rows"] tr', { hasText: text });

async function adminApi(path) {
  const response = await fetch(`${ADMIN()}${path}`, { headers: { Authorization: `Bearer ${TOKEN()}` } });
  return response.json();
}

test("誤ったトークンでは一覧を読めず、理由が画面に出る", async ({ page }) => {
  await page.goto(`${ADMIN()}/`);
  await page.getByLabel("トークン").fill("wrong-token-wrong-token");
  await page.getByRole("button", { name: "一覧を読み込む" }).click();
  await expect(page.locator('[data-role="admin-message"]')).toHaveText("管理用トークンが正しくありません");
});

test("タグを選んで止める（既定では config と層は止めない）", async ({ page }) => {
  const repo = uniqueRepo("e2e-default/app");
  const kept = await warm(repo, "v1");
  const other = await warm(repo, "v2");
  acceptDialogs(page);
  await openAdmin(page, repo);

  await tagCheckbox(page, "v1").check();
  await page.getByRole("button", { name: "選んだタグを拒否" }).click();
  await expect(page.locator('[data-role="admin-message"]')).toContainText("1 件を拒否しました");

  // 止めたタグが一覧に出る
  await expect(row(page, `${repo}:v1`)).toHaveCount(1);
  await expect(row(page, `${repo}:v1`)).toContainText("関連するダイジェスト 1 件も止めています");
  // 選ばなかったタグは止まらない
  await expect(row(page, `${repo}:v2`)).toHaveCount(0);

  expect(await status(manifestUrl(repo, "v1"))).toBe(403);
  expect(await status(manifestUrl(repo, kept.manifestDigest))).toBe(403);
  expect(await status(manifestUrl(repo, "v2"))).toBe(200);
  expect(await status(manifestUrl(repo, other.manifestDigest))).toBe(200);
  // 既定では config と層は止めない
  expect(await status(blobUrl(repo, kept.layerDigest))).toBe(200);
  expect(await status(blobUrl(repo, kept.configDigest))).toBe(200);
});

test("「config と層も止める」を選ぶと層の取得も 403 になる", async ({ page }) => {
  const repo = uniqueRepo("e2e-layers/app");
  const image = await warm(repo, "v1");
  const messages = acceptDialogs(page);
  await openAdmin(page, repo);

  await tagCheckbox(page, "v1").check();
  await page.getByLabel("config と層（layer）も止める").check();
  await page.getByRole("button", { name: "選んだタグを拒否" }).click();
  await expect(row(page, `${repo}:v1`)).toHaveCount(1);
  expect(messages[0]).toContain("config と層も止めます");
  await expect(row(page, `${repo}:v1`)).toContainText("関連するダイジェスト 3 件も止めています");

  expect(await status(manifestUrl(repo, "v1"))).toBe(403);
  expect(await status(blobUrl(repo, image.layerDigest))).toBe(403);
  expect(await status(blobUrl(repo, image.configDigest))).toBe(403);
});

test("タグに由来するだけのダイジェストは一覧に出ない", async ({ page }) => {
  const repo = uniqueRepo("e2e-derived/app");
  const image = await warm(repo, "v1");
  acceptDialogs(page);
  await openAdmin(page, repo);

  await tagCheckbox(page, "v1").check();
  await page.getByRole("button", { name: "選んだタグを拒否" }).click();
  await expect(row(page, `${repo}:v1`)).toHaveCount(1);

  // 管理 API の上では導出したダイジェストが登録されているが、画面には並ばない
  const entries = await adminApi("/admin/api/denylist");
  const derived = entries.find((e) => e.kind === "digest" && e.value === image.manifestDigest);
  expect(derived).toBeTruthy();
  expect(derived.manual).toBe(false);
  await expect(page.locator('[data-role="denylist-rows"]')).not.toContainText(image.manifestDigest);
  await expect(page.locator('[data-role="denylist-rows"] tr', { hasText: "ダイジェスト" }).filter({ hasText: image.manifestDigest })).toHaveCount(0);
});

test("タグを解除すると、導出したダイジェストもまとめて取得できるようになる", async ({ page }) => {
  const repo = uniqueRepo("e2e-lift/app");
  const image = await warm(repo, "v1");
  const messages = acceptDialogs(page);
  await openAdmin(page, repo);

  await tagCheckbox(page, "v1").check();
  await page.getByRole("button", { name: "選んだタグを拒否" }).click();
  await expect(row(page, `${repo}:v1`)).toHaveCount(1);
  expect(await status(manifestUrl(repo, image.manifestDigest))).toBe(403);

  await row(page, `${repo}:v1`).getByRole("button", { name: "解除" }).click();
  await expect(row(page, `${repo}:v1`)).toHaveCount(0);
  expect(messages.at(-1)).toContain(`拒否を解除します。${repo}:v1`);

  expect(await status(manifestUrl(repo, "v1"))).toBe(200);
  expect(await status(manifestUrl(repo, image.manifestDigest))).toBe(200);
});

test("直接登録したダイジェストの解除では、タグ由来の拒否が続くことを確認文で知らせる", async ({ page }) => {
  const repo = uniqueRepo("e2e-direct/app");
  const image = await warm(repo, "v1");
  const messages = acceptDialogs(page);
  await openAdmin(page, repo);

  await tagCheckbox(page, "v1").check();
  await page.getByRole("button", { name: "選んだタグを拒否" }).click();
  await expect(row(page, `${repo}:v1`)).toHaveCount(1);

  // タグの導出と同じダイジェストを、運用者が直接登録する
  await page.getByText("リポジトリ参照・ダイジェストを直接登録").click();
  await page.locator('[data-role="denylist-kind"]').selectOption("digest");
  await page.locator('[data-role="denylist-value"]').fill(image.manifestDigest);
  await page.getByRole("button", { name: "拒否リストへ登録" }).click();
  const direct = row(page, image.manifestDigest);
  await expect(direct).toHaveCount(1);

  await direct.getByRole("button", { name: "解除" }).click();
  await expect(direct).toHaveCount(0);
  expect(messages.at(-1)).toContain(`拒否を解除します。${image.manifestDigest}`);
  expect(messages.at(-1)).toContain(`このダイジェストは次のタグの拒否にも由来するため、拒否は続きます: ${repo}:v1`);
  // タグが残る間は止まったまま
  expect(await status(manifestUrl(repo, image.manifestDigest))).toBe(403);
  await expect(row(page, `${repo}:v1`)).toHaveCount(1);
});

test("直接登録だけのダイジェストの解除には、タグ由来の注記が付かない", async ({ page }) => {
  const repo = uniqueRepo("e2e-plain/app");
  const image = await warm(repo, "v1");
  const messages = acceptDialogs(page);
  await openAdmin(page, repo);

  await page.getByText("リポジトリ参照・ダイジェストを直接登録").click();
  await page.locator('[data-role="denylist-kind"]').selectOption("digest");
  await page.locator('[data-role="denylist-value"]').fill(image.layerDigest);
  await page.locator('[data-role="denylist-reason"]').fill("直接登録");
  await page.getByRole("button", { name: "拒否リストへ登録" }).click();
  const direct = row(page, image.layerDigest);
  await expect(direct).toContainText("直接登録");
  expect(await status(blobUrl(repo, image.layerDigest))).toBe(403);

  await direct.getByRole("button", { name: "解除" }).click();
  await expect(direct).toHaveCount(0);
  expect(messages.at(-1)).toBe(`拒否を解除します。${image.layerDigest}`);
  expect(await status(blobUrl(repo, image.layerDigest))).toBe(200);
});

test("登録中に理由欄が空になっても、2 タグ目に理由が引き継がれる", async ({ page }) => {
  const repo = uniqueRepo("e2e-reason/app");
  const first = await warm(repo, "v1");
  const second = await warm(repo, "v2");
  acceptDialogs(page);
  await openAdmin(page, repo);

  // 1 件目の登録の最中に理由欄が空になる状況を作る（実際の操作では、先に終わった
  // 側が欄を空にする）。2 件目の要求が出る前に空にしても、送られる理由は変わらない。
  let posts = 0;
  await page.route("**/admin/api/denylist", async (route) => {
    if (route.request().method() === "POST") {
      posts += 1;
      if (posts === 1) await page.locator('[data-role="image-reason"]').fill("");
    }
    await route.continue();
  });

  await tagCheckbox(page, "v1").check();
  await tagCheckbox(page, "v2").check();
  await page.locator('[data-role="image-reason"]').fill("セキュリティ上の理由");
  await page.getByRole("button", { name: "選んだタグを拒否" }).click();
  await expect(page.locator('[data-role="admin-message"]')).toContainText("2 件を拒否しました");

  await expect(row(page, `${repo}:v1`)).toContainText("セキュリティ上の理由");
  await expect(row(page, `${repo}:v2`)).toContainText("セキュリティ上の理由");
  await expect(page.locator('[data-role="image-reason"]')).toHaveValue("");

  expect(await status(manifestUrl(repo, "v1"))).toBe(403);
  expect(await status(manifestUrl(repo, "v2"))).toBe(403);
  expect(await status(manifestUrl(repo, first.manifestDigest))).toBe(403);
  expect(await status(manifestUrl(repo, second.manifestDigest))).toBe(403);
});

test("リポジトリを直接登録すると、別の名前とダイジェストでも取得できず、config と層も選べる", async ({ page }) => {
  const repo = uniqueRepo("e2e-repo/app");
  const alias = uniqueRepo("e2e-repo/alias");
  const image = await warm(repo, "v1");
  const messages = acceptDialogs(page);
  await openAdmin(page, repo);
  expect(await status(manifestUrl(alias, image.manifestDigest))).toBe(200);

  await page.getByText("リポジトリ参照・ダイジェストを直接登録").click();
  await page.locator('[data-role="denylist-kind"]').selectOption("repository");
  await page.locator('[data-role="denylist-value"]').fill(repo);
  await page.locator('[data-role="denylist-include-layers"]').check();
  await page.getByRole("button", { name: "拒否リストへ登録" }).click();

  await expect(row(page, repo)).toHaveCount(1);
  await expect(row(page, repo)).toContainText("関連するダイジェスト 3 件も止めています（config と層を含む）");
  expect(await status(manifestUrl(alias, image.manifestDigest))).toBe(403);
  expect(await status(blobUrl(alias, image.layerDigest))).toBe(403);

  await row(page, repo).getByRole("button", { name: "解除" }).click();
  await expect(row(page, repo)).toHaveCount(0);
  expect(messages.at(-1)).toBe(`拒否を解除します。${repo}`);
  expect(await status(manifestUrl(alias, image.manifestDigest))).toBe(200);
  expect(await status(blobUrl(alias, image.layerDigest))).toBe(200);
});

test("登録済みだが失敗と応答された時は、登録されていることを示す", async ({ page }) => {
  const repo = uniqueRepo("e2e-partly/app");
  await warm(repo, "v1");
  await openAdmin(page, repo);
  await page.route("**/admin/api/denylist", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    await route.fulfill({ status: 500, json: { error: "一部を保存できません", registered: true } });
  });

  await page.getByText("リポジトリ参照・ダイジェストを直接登録").click();
  await page.locator('[data-role="denylist-kind"]').selectOption("repository");
  await page.locator('[data-role="denylist-value"]').fill(repo);
  await page.getByRole("button", { name: "拒否リストへ登録" }).click();
  const message = page.locator('[data-role="admin-message"]');
  await expect(message).toContainText("拒否リストには登録されています");
  await expect(message).toContainText("まだすべて止まっていない可能性があります");
  await expect(message).not.toContainText("この時点から配信されません");
  await expect(message).toContainText("一部を保存できません");
});

test("タグを選んだ拒否で登録済みだが問題がある分は、止め終えた件数と分けて示す", async ({ page }) => {
  const repo = uniqueRepo("e2e-partly-tag/app");
  await warm(repo, "v1");
  await openAdmin(page, repo);
  await page.route("**/admin/api/denylist", async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      return route.fulfill({
        json: [
          {
            kind: "tag",
            value: `${repo}:v1`,
            reason: "テスト",
            registered_at: 0,
            manual: true,
            include_layers: true,
            sources: [],
            pending_manifests: ["sha256:" + "a".repeat(64)],
          },
        ],
      });
    }
    await route.fulfill({ status: 500, json: { error: "未取得があります", registered: true } });
  });
  page.on("dialog", (dialog) => dialog.accept());

  await page.locator('[data-role="image-tags"] input[value="v1"]').check();
  await page.locator('[data-role="image-deny"]').click();
  const message = page.locator('[data-role="admin-message"]');
  await expect(message).toContainText("1 件はタグ名の拒否を登録しましたが");
  await expect(message).toContainText("まだすべて止まっていない可能性があります");
  await expect(message).not.toContainText("件を拒否しました");
  await expect(message).not.toContainText("失敗:");
  await expect(page.locator('[data-role="denylist-rows"]')).toContainText("未完了のマニフェスト 1 件");
});

test("読めないタグの記録がある拒否は、止め切れていない可能性を一覧に出す", async ({ page }) => {
  const repo = uniqueRepo("e2e-unreadable-record/app");
  await warm(repo, "v1");
  await page.route("**/admin/api/denylist", (route) =>
    route.fulfill({
      json: [
        {
          kind: "repository",
          value: repo,
          reason: "テスト",
          registered_at: 0,
          manual: true,
          include_layers: false,
          sources: [],
          unreadable_tag_records: true,
        },
      ],
    }),
  );
  await openAdmin(page, repo);

  await expect(page.locator('[data-role="denylist-rows"]')).toContainText(
    "読めないタグの記録があります（止め切れていない可能性があります）",
  );
});
