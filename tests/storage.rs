//! OCI Image Layout による永続化のテスト。
//!
//! 対象要求: REQ-0020 〜 REQ-0029（`CLAUDE.md` の実装順序 3.）。
//! テスト名は `docs/requirements/storage.yaml` の `verification.ref` と一致させてある。

use oci_cache::cache::{ManifestCache, ManifestReference, OciBlobSource};
use oci_cache::routing::Upstream;
use oci_cache::storage::{filesystem_capacity, Layout, TagIndex};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn digest_of(content: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(content)))
}

async fn spawn_upstream(id: &str) -> (Upstream, MockServer) {
    let server = MockServer::start().await;
    (Upstream::new(id, server.uri()), server)
}

/// 認証方式の確認（`GET /v2/`）に challenge の無い成功応答を返すよう登録する。
async fn register_anonymous_v2(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v2/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
}

async fn register_blob(server: &MockServer, repository: &str, digest: &str, content: &[u8]) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/blobs/{digest}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .mount(server)
        .await;
}

async fn register_manifest(server: &MockServer, repository: &str, reference: &str, content: &[u8]) {
    Mock::given(method("GET"))
        .and(path(format!("/v2/{repository}/manifests/{reference}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .mount(server)
        .await;
}

/// REQ-0020: 保存するデータの配置は OCI Image Layout 仕様に準拠する。
/// `upstreams/<registry>/` 配下に `oci-layout` と `index.json`、共有
/// `blobs/` へのシンボリックリンクが揃い、そのディレクトリ単体が検査可能
/// になっていることを確認する。
#[tokio::test]
async fn layout_conforms_to_oci_image_layout() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();

    let content = b"manifest content for layout conformance test".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    layout
        .put_tag("docker.io", "library/nginx", "latest", &digest)
        .await
        .unwrap();

    let upstream_dir = root.path().join("upstreams").join("docker.io");

    let layout_marker: serde_json::Value = serde_json::from_slice(
        &tokio::fs::read(upstream_dir.join("oci-layout"))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(layout_marker["imageLayoutVersion"], "1.0.0");

    let index: serde_json::Value = serde_json::from_slice(
        &tokio::fs::read(upstream_dir.join("index.json"))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(index["schemaVersion"], 2);
    let manifests = index["manifests"].as_array().unwrap();
    assert_eq!(manifests.len(), 1);
    assert_eq!(manifests[0]["digest"], digest);
    assert_eq!(
        manifests[0]["annotations"]["org.opencontainers.image.ref.name"],
        "library/nginx:latest"
    );

    // blobs はシンボリックリンクで共有ストアを指し、実体をそのまま読める
    let blobs_link = upstream_dir.join("blobs");
    let metadata = tokio::fs::symlink_metadata(&blobs_link).await.unwrap();
    assert!(metadata.file_type().is_symlink());
    let hex = digest.strip_prefix("sha256:").unwrap();
    let via_symlink = tokio::fs::read(blobs_link.join("sha256").join(hex))
        .await
        .unwrap();
    assert_eq!(via_symlink, content);
}

/// REQ-0021: 複数の上流レジストリから取得したイメージが同一ダイジェストの
/// blob を含む時、その blob は1つだけ保存する。
#[tokio::test]
async fn identical_blob_stored_once_across_upstreams() {
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let repo = "library/nginx";
    let content = b"shared base layer".to_vec();
    let digest = digest_of(&content);
    register_anonymous_v2(&docker_server).await;
    register_anonymous_v2(&ghcr_server).await;
    register_blob(&docker_server, repo, &digest, &content).await;
    register_blob(&ghcr_server, repo, &digest, &content).await;

    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();

    let path_a = layout.get_blob(&docker, repo, &digest).await.unwrap();
    let path_b = layout.get_blob(&ghcr, repo, &digest).await.unwrap();

    assert_eq!(path_a, path_b);
    // 2回目（ghcr.io 経由）は保存済みのため、ghcr.io へは blob 要求が
    // 発生しない
    let blob_path = format!("/v2/{repo}/blobs/{digest}");
    assert!(ghcr_server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|request| request.url.path() != blob_path));
}

/// REQ-0022: 保存するタグの情報は上流レジストリごとに分離して管理する。
#[tokio::test]
async fn tag_namespace_is_separated_per_upstream() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let repo = "library/nginx";
    let tag = "latest";
    let digest_a = digest_of(b"docker.io content");
    let digest_b = digest_of(b"ghcr.io content");

    layout
        .put_tag("docker.io", repo, tag, &digest_a)
        .await
        .unwrap();
    layout
        .put_tag("ghcr.io", repo, tag, &digest_b)
        .await
        .unwrap();

    assert_eq!(
        layout.get_tag("docker.io", repo, tag).await.unwrap(),
        Some(digest_a)
    );
    assert_eq!(
        layout.get_tag("ghcr.io", repo, tag).await.unwrap(),
        Some(digest_b)
    );
    assert!(root.path().join("upstreams/docker.io/index.json").exists());
    assert!(root.path().join("upstreams/ghcr.io/index.json").exists());
}

/// REQ-0023: 保存済みデータの合計サイズが設定された上限に達した時、最終
/// 参照時刻が古い blob から順に削除する。
#[tokio::test]
async fn eviction_removes_least_recently_used_blob() {
    let root = tempdir().unwrap();
    let content_a = vec![0xAAu8; 100];
    let content_b = vec![0xBBu8; 100];
    let digest_a = digest_of(&content_a);
    let digest_b = digest_of(&content_b);

    // 片方しか収まらない上限にする
    let layout = Layout::new(root.path(), Some(150)).unwrap();

    layout.store_blob(&digest_a, &content_a).await.unwrap();
    layout.store_blob(&digest_b, &content_b).await.unwrap();
    // 退避は応答の経路ではなく維持管理が行う
    layout.run_maintenance_once().await.unwrap();

    let blobs_dir = root.path().join("blobs/sha256");
    let hex_a = digest_a.strip_prefix("sha256:").unwrap();
    let hex_b = digest_b.strip_prefix("sha256:").unwrap();
    assert!(
        !blobs_dir.join(hex_a).exists(),
        "先に保存した blob が退避されていない"
    );
    assert!(
        blobs_dir.join(hex_b).exists(),
        "後から保存した blob まで消えている"
    );
}

/// REQ-0023（続き）: 単体で容量上限を超える blob を保存した直後、退避処理が
/// その blob 自身を削除してしまわないことを確認する（CodeRabbit レビュー
/// 指摘: `touch` した直後の digest は通常もっとも新しく退避されにくいが、
/// 他に削れる blob が無くなった末尾では自分自身が最古の候補として選ばれ
/// うる。削除すると呼び出し元に返すパスの実体が消える）。
#[tokio::test]
async fn freshly_stored_blob_exceeding_capacity_alone_is_not_evicted() {
    let root = tempdir().unwrap();
    let content = vec![0xCCu8; 100];
    let digest = digest_of(&content);

    // どの blob 単体の容量（100バイト）よりも小さい上限にする
    let layout = Layout::new(root.path(), Some(10)).unwrap();

    let path = layout.store_blob(&digest, &content).await.unwrap();
    layout.run_maintenance_once().await.unwrap();

    assert_eq!(
        tokio::fs::read(&path).await.unwrap(),
        content,
        "保存した直後の blob が、自分自身の退避によって消えている"
    );
}

/// REQ-0024: 上流レジストリから blob を取得した時、受信した内容から計算
/// したダイジェストが要求したダイジェストと一致しない場合、その内容を
/// 保存せず誤りを返す。
#[tokio::test]
async fn digest_mismatch_rejects_and_does_not_store() {
    let server = MockServer::start().await;
    let repo = "library/nginx";
    let actual_content = b"actual content".to_vec();
    let wrong_digest = digest_of(b"completely different content");

    register_anonymous_v2(&server).await;
    // 要求されたダイジェストに対して、一致しない内容を返す上流を再現する
    register_blob(&server, repo, &wrong_digest, &actual_content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();

    let result = layout.get_blob(&upstream, repo, &wrong_digest).await;

    assert!(result.is_err());
    let hex = wrong_digest.strip_prefix("sha256:").unwrap();
    assert!(!root.path().join("blobs/sha256").join(hex).exists());
}

/// REQ-0025: マニフェストが置換された時、どのマニフェストからも参照され
/// なくなった blob を削除する。
#[tokio::test]
async fn unreferenced_blob_is_collected() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let repo = "library/nginx";
    let tag = "latest";

    let old_config = b"old config".to_vec();
    let old_config_digest = digest_of(&old_config);
    let old_layer = b"old layer content".to_vec();
    let old_layer_digest = digest_of(&old_layer);
    let old_manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "config": {"digest": old_config_digest, "mediaType": "application/vnd.oci.image.config.v1+json", "size": 0},
        "layers": [{"digest": old_layer_digest, "mediaType": "application/vnd.oci.image.layer.v1.tar", "size": 0}],
    }))
    .unwrap();
    let old_manifest_digest = digest_of(&old_manifest_bytes);

    layout
        .store_blob(&old_config_digest, &old_config)
        .await
        .unwrap();
    layout
        .store_blob(&old_layer_digest, &old_layer)
        .await
        .unwrap();
    layout
        .store_blob(&old_manifest_digest, &old_manifest_bytes)
        .await
        .unwrap();
    layout
        .put_tag("docker.io", repo, tag, &old_manifest_digest)
        .await
        .unwrap();

    // 新しいマニフェストへ置き換える
    let new_config = b"new config".to_vec();
    let new_config_digest = digest_of(&new_config);
    let new_layer = b"new layer content".to_vec();
    let new_layer_digest = digest_of(&new_layer);
    let new_manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "config": {"digest": new_config_digest, "mediaType": "application/vnd.oci.image.config.v1+json", "size": 0},
        "layers": [{"digest": new_layer_digest, "mediaType": "application/vnd.oci.image.layer.v1.tar", "size": 0}],
    }))
    .unwrap();
    let new_manifest_digest = digest_of(&new_manifest_bytes);

    layout
        .store_blob(&new_config_digest, &new_config)
        .await
        .unwrap();
    layout
        .store_blob(&new_layer_digest, &new_layer)
        .await
        .unwrap();
    layout
        .store_blob(&new_manifest_digest, &new_manifest_bytes)
        .await
        .unwrap();
    // 同じタグを新しいダイジェストで上書きする。既存の記録と異なるため GC
    // が走る
    layout
        .put_tag("docker.io", repo, tag, &new_manifest_digest)
        .await
        .unwrap();
    // 回収は応答の経路ではなく維持管理が行う
    layout.collect_pending_garbage().await.unwrap();

    let blobs_dir = root.path().join("blobs/sha256");
    let exists = |digest: &str| {
        blobs_dir
            .join(digest.strip_prefix("sha256:").unwrap())
            .exists()
    };

    assert!(
        !exists(&old_manifest_digest),
        "置き換えられた旧マニフェストが残っている"
    );
    assert!(
        !exists(&old_config_digest),
        "どこからも参照されない旧 config が残っている"
    );
    assert!(
        !exists(&old_layer_digest),
        "どこからも参照されない旧レイヤーが残っている"
    );
    assert!(exists(&new_manifest_digest));
    assert!(exists(&new_config_digest));
    assert!(exists(&new_layer_digest));
}

/// REQ-0025（続き）: タグが Image Index（マニフェストリスト）を指す場合、
/// その子マニフェストが参照する config・layers（2階層目）も GC で回収
/// されない（CodeRabbit レビュー指摘: 到達判定が1階層しか辿っていないと、
/// 子マニフェスト自身は live のまま、その config・layers だけ誤って
/// 回収してしまう）。
#[tokio::test]
async fn gc_preserves_layers_referenced_through_image_index() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let repo = "library/nginx";
    let tag = "latest";

    let config = b"amd64 config".to_vec();
    let config_digest = digest_of(&config);
    let layer = b"amd64 layer content".to_vec();
    let layer_digest = digest_of(&layer);
    let child_manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "config": {"digest": config_digest, "mediaType": "application/vnd.oci.image.config.v1+json", "size": 0},
        "layers": [{"digest": layer_digest, "mediaType": "application/vnd.oci.image.layer.v1.tar", "size": 0}],
    }))
    .unwrap();
    let child_manifest_digest = digest_of(&child_manifest_bytes);

    let index_bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"digest": child_manifest_digest, "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 0, "platform": {"architecture": "amd64", "os": "linux"}}],
    }))
    .unwrap();
    let index_digest = digest_of(&index_bytes);

    layout.store_blob(&config_digest, &config).await.unwrap();
    layout.store_blob(&layer_digest, &layer).await.unwrap();
    layout
        .store_blob(&child_manifest_digest, &child_manifest_bytes)
        .await
        .unwrap();
    // 子マニフェストは、取得した時にマニフェストとして記録される（REQ-0088）。
    layout
        .access_index()
        .record_manifest(&child_manifest_digest);
    layout
        .store_blob(&index_digest, &index_bytes)
        .await
        .unwrap();
    layout
        .put_tag("docker.io", repo, tag, &index_digest)
        .await
        .unwrap();

    // put_tag 自身は置き換え前が無い（初回）ため GC を起こさない。到達
    // 判定そのものを確認したいので、ここで明示的に呼ぶ。
    layout.collect_garbage().await.unwrap();

    let blobs_dir = root.path().join("blobs/sha256");
    let exists = |digest: &str| {
        blobs_dir
            .join(digest.strip_prefix("sha256:").unwrap())
            .exists()
    };

    assert!(exists(&index_digest));
    assert!(
        exists(&child_manifest_digest),
        "Image Index の子マニフェストが回収されている"
    );
    assert!(
        exists(&config_digest),
        "子マニフェストが参照する config が誤って回収されている"
    );
    assert!(
        exists(&layer_digest),
        "子マニフェストが参照する layer が誤って回収されている"
    );
}

/// 4 MiB を超える Image Index（正常な内容だが、注釈で大きくしたもの）と、その子。
async fn store_oversized_index(layout: &Layout) -> (String, String) {
    let child = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "config": {"digest": digest_of(b"c"), "mediaType": "x", "size": 0},
        "layers": [],
    }))
    .unwrap();
    let child_digest = digest_of(&child);
    let index = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "annotations": {"padding": "a".repeat(5 * 1024 * 1024)},
        "manifests": [{"digest": child_digest, "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 0}],
    }))
    .unwrap();
    let index_digest = digest_of(&index);
    layout.store_blob(&child_digest, &child).await.unwrap();
    layout.store_blob(&index_digest, &index).await.unwrap();
    layout
        .put_tag("docker.io", "library/big", "1", &index_digest)
        .await
        .unwrap();
    (index_digest, child_digest)
}

/// REQ-0025 / REQ-0087: タグが直接指すマニフェストが読み込みの上限（4 MiB）を超える時、
/// GC は読み飛ばさず、辿れないものとして回収を見送る。読み飛ばすと、上限を超える
/// Image Index の子が未参照に見えて回収される。
#[tokio::test]
async fn gc_still_follows_an_image_index_larger_than_the_derivation_limit() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let (_, child_digest) = store_oversized_index(&layout).await;

    layout.collect_garbage().await.unwrap();

    assert!(
        root.path()
            .join("blobs/sha256")
            .join(child_digest.strip_prefix("sha256:").unwrap())
            .exists(),
        "上限を超える Image Index の子が GC で回収された"
    );
}

/// REQ-0087: Image Index が子として挙げただけの、上限を超える実体（blob として保存された
/// 大きな内容）は、マニフェストとして保存したものではない。読まず、参照を持たないものとして
/// 扱い、それが理由で回収が止まらない（要求を送るだけで回収を止められないように）。
#[tokio::test]
async fn gc_is_not_stalled_by_an_oversized_child_listed_by_an_index() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let big = vec![b'x'; 5 * 1024 * 1024];
    let big_digest = digest_of(&big);
    let index = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"digest": big_digest, "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 0}],
    }))
    .unwrap();
    let index_digest = digest_of(&index);
    let orphan = b"orphan blob".to_vec();
    let orphan_digest = digest_of(&orphan);
    layout.store_blob(&big_digest, &big).await.unwrap();
    layout.store_blob(&index_digest, &index).await.unwrap();
    layout.store_blob(&orphan_digest, &orphan).await.unwrap();
    layout
        .put_tag("docker.io", "library/big", "1", &index_digest)
        .await
        .unwrap();

    let collected = layout.collect_garbage().await.unwrap();

    assert!(
        collected.contains(&orphan_digest),
        "上限を超える子のために回収が止まっている"
    );
}

/// REQ-0088: Image Index が子として挙げただけで、マニフェストとして保存した記録の無い
/// 実体は、小さくても JSON でなくても、読まず、参照を持たないものとして扱う。
/// 読んで解釈に失敗して「辿れない」とすると、要求を送るだけで回収を止められる。
#[tokio::test]
async fn gc_is_not_stalled_by_a_small_unrecorded_child_listed_by_an_index() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let junk = b"not json at all".to_vec();
    let junk_digest = digest_of(&junk);
    let index = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"digest": junk_digest, "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": 0}],
    }))
    .unwrap();
    let index_digest = digest_of(&index);
    let orphan = b"orphan blob".to_vec();
    let orphan_digest = digest_of(&orphan);
    layout.store_blob(&junk_digest, &junk).await.unwrap();
    layout.store_blob(&index_digest, &index).await.unwrap();
    layout.store_blob(&orphan_digest, &orphan).await.unwrap();
    layout
        .put_tag("docker.io", "library/junk", "1", &index_digest)
        .await
        .unwrap();

    let collected = layout.collect_garbage().await.unwrap();

    assert!(
        collected.contains(&orphan_digest),
        "記録の無い小さな子のために回収が止まっている"
    );
}

/// REQ-0088: 退避や完全性検査で外した記録を戻す時、マニフェストとしての記録も戻す。
/// 戻さないと、実体が残っているのに、保存済みの応答と stale 応答が返せなくなる。
#[test]
fn restoring_a_taken_record_keeps_the_manifest_record() {
    use oci_cache::storage::AccessIndex;
    let dir = tempdir().unwrap();
    let index = AccessIndex::open(dir.path().join("index.redb")).unwrap();
    index.touch("sha256:m", 10);
    index.record_manifest("sha256:m");
    index.touch("sha256:b", 20);

    let taken = index.take("sha256:m").unwrap();
    assert!(taken.manifest);
    assert!(!index.is_manifest("sha256:m"));
    index.restore("sha256:m", taken);
    assert!(index.is_manifest("sha256:m"), "記録を戻していない");

    // blob（記録なし）は、戻しても記録を増やさない。
    let taken = index.take("sha256:b").unwrap();
    assert!(!taken.manifest);
    index.restore("sha256:b", taken);
    assert!(!index.is_manifest("sha256:b"));

    // 退避の経路（連番が変わっていなければ外す）も同じ。
    let seq = index
        .snapshot()
        .into_iter()
        .find(|r| r.digest == "sha256:m")
        .unwrap()
        .seq;
    let taken = index.take_if_unchanged("sha256:m", seq).unwrap();
    index.restore("sha256:m", taken);
    assert!(index.is_manifest("sha256:m"));
    // 永続化しても保たれる。
    index.flush().unwrap();
    drop(index);
    let reopened = AccessIndex::open(dir.path().join("index.redb")).unwrap();
    assert!(reopened.is_manifest("sha256:m"));
}

/// REQ-0088 / REQ-0077: 完全性検査が実体の削除に失敗して記録を戻す時、
/// マニフェストとしての記録も戻る。
#[tokio::test]
async fn integrity_restore_keeps_the_manifest_record_when_removal_fails() {
    use oci_cache::storage::IntegrityStage;

    let root = tempdir().unwrap();
    let mut layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = b"manifest-like content whose removal fails".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    layout.access_index().record_manifest(&digest);
    let path = layout.blob_path(&digest).unwrap();
    std::fs::write(&path, b"bit rot").unwrap();
    let blocked = path.clone();
    layout.set_integrity_hook(hook_at(IntegrityStage::Removing, move |_| {
        std::fs::remove_file(&blocked).unwrap();
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("keep"), b"x").unwrap();
    }));

    layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert!(
        layout.access_index().is_manifest(&digest),
        "外した記録を戻す時に、マニフェストの記録が失われた"
    );
}

/// タグの拒否と同じ手順で `repository:tag` の内容を辿る。辿れないものがあれば誤り。
async fn tag_contents(
    layout: &Layout,
    repository: &str,
    tag: &str,
) -> Result<Option<oci_cache::storage::TagContents>, Vec<String>> {
    let _guard = layout.lock_tags().await;
    let (roots, records, cached) = layout.tag_roots_locked(&[repository], tag).await;
    assert!(records.is_empty(), "{records:?}");
    if !cached {
        return Ok(None);
    }
    let (contents, unreadable) = layout.walk_contents(roots).await;
    if unreadable.is_empty() {
        Ok(Some(contents))
    } else {
        Err(unreadable)
    }
}

/// REQ-0051 / REQ-0104: タグの拒否のためにタグから内容を辿る時は、巨大なファイルを
/// 主記憶に載せない。上限を超えるマニフェストは辿れないので、部分的な結果
/// （子や config・layers が漏れた拒否）を返さず、誤りにする。
#[tokio::test]
async fn tag_contents_does_not_read_manifests_larger_than_the_limit() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    store_oversized_index(&layout).await;

    let result = tag_contents(&layout, "library/big", "1").await;

    assert!(result.is_err(), "辿れないのに、部分的な結果を返した");
}

/// REQ-0022（続き）: タグ索引（`index.json`）が壊れている（解析できない）
/// 場合、空の索引として黙って読み替えず、エラーとして伝える（CodeRabbit
/// レビュー指摘: 黙って読み替えると、以降の書き込みが既存のタグ記録を
/// 上書きして失い、GC がまだ参照されている blob を誤って回収しうる）。
#[tokio::test]
async fn corrupted_tag_index_is_reported_as_error_not_silently_reset() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let repo = "library/nginx";
    let tag = "latest";
    let digest = digest_of(b"some manifest content");

    layout
        .put_tag("docker.io", repo, tag, &digest)
        .await
        .unwrap();

    let index_path = root.path().join("upstreams/docker.io/index.json");
    tokio::fs::write(&index_path, b"not valid json")
        .await
        .unwrap();

    let result = layout.get_tag("docker.io", repo, tag).await;

    assert!(
        result.is_err(),
        "壊れた index.json を空の索引として読み替えてしまっている"
    );
}

/// REQ-0026: 保存領域の使用量の既定の上限は、保存先ファイルシステムの
/// 全容量の50パーセント。
#[test]
fn default_capacity_is_half_of_filesystem() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), None).unwrap();
    let total = filesystem_capacity(root.path()).unwrap();
    assert_eq!(layout.capacity_bytes(), total / 2);
}

/// REQ-0027: 運用者が保存領域の上限を設定した時、既定値ではなく設定された
/// 値を上限として使う。
#[test]
fn configured_capacity_overrides_default() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(12345)).unwrap();
    assert_eq!(layout.capacity_bytes(), 12345);
}

/// REQ-0028: 退避によって削除された blob が以降の要求で必要になった時、
/// 記録された上流レジストリからその blob を再取得する。
#[tokio::test]
async fn evicted_blob_is_refetched_on_demand() {
    let server = MockServer::start().await;
    let repo = "library/nginx";
    let content_a = vec![0xAAu8; 100];
    let content_b = vec![0xBBu8; 100];
    let digest_a = digest_of(&content_a);
    let digest_b = digest_of(&content_b);

    register_anonymous_v2(&server).await;
    register_blob(&server, repo, &digest_a, &content_a).await;
    register_blob(&server, repo, &digest_b, &content_b).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(150)).unwrap();

    layout.get_blob(&upstream, repo, &digest_a).await.unwrap();
    layout.get_blob(&upstream, repo, &digest_b).await.unwrap();
    layout.run_maintenance_once().await.unwrap(); // digest_a が退避される

    let hex_a = digest_a.strip_prefix("sha256:").unwrap();
    assert!(!root.path().join("blobs/sha256").join(hex_a).exists());

    let requests_before = server.received_requests().await.unwrap().len();

    let path = layout.get_blob(&upstream, repo, &digest_a).await.unwrap();

    assert_eq!(tokio::fs::read(&path).await.unwrap(), content_a);
    let requests_after = server.received_requests().await.unwrap().len();
    assert!(
        requests_after > requests_before,
        "退避された blob が上流へ再取得されていない"
    );
}

/// REQ-0029: ダイジェストを指定してマニフェストを上流レジストリから取得
/// した時、受信した内容から計算したダイジェストが要求したダイジェストと
/// 一致しない場合、その内容を保存せず誤りを返す。
#[tokio::test]
async fn manifest_digest_mismatch_rejects_and_does_not_store() {
    let server = MockServer::start().await;
    let repo = "library/nginx";
    let actual_content = b"actual manifest content".to_vec();
    let wrong_digest = digest_of(b"completely different manifest content");

    register_anonymous_v2(&server).await;
    register_manifest(&server, repo, &wrong_digest, &actual_content).await;

    let upstream = Upstream::new("docker.io", server.uri());
    let store_dir = tempdir().unwrap();
    let cache = ManifestCache::new(store_dir.path(), OciBlobSource::new());

    let result = cache
        .get(
            &upstream,
            repo,
            &ManifestReference::Digest(wrong_digest.clone()),
        )
        .await;

    assert!(result.is_err());
    let hex = wrong_digest.strip_prefix("sha256:").unwrap();
    assert!(!store_dir.path().join("blobs/sha256").join(hex).exists());
}

/// タグが指すダイジェストが変わっていない時、`TagIndex::put` は
/// `index.json` への書き込みを行わない（CodeRabbit レビュー指摘:
/// `crate::server` はタグ参照が解決できるたびに（キャッシュ命中かどうかに
/// かかわらず）`put` を呼ぶため、これが無いと命中時にも毎回 index.json
/// の読み書きが発生する）。書き込みが実際に起きたかどうかを、ファイルの
/// 変更時刻が変わらないことで確認する。
#[tokio::test]
async fn tag_index_put_skips_write_when_digest_unchanged() {
    let dir = tempdir().unwrap();
    let index = TagIndex::new(dir.path().to_path_buf());
    let digest = digest_of(b"unchanged content");

    index.put("library/nginx", "latest", &digest).await.unwrap();
    let index_path = dir.path().join("index.json");
    let mtime_after_first_put = std::fs::metadata(&index_path).unwrap().modified().unwrap();

    // ファイルの変更時刻の分解能より確実に大きい間隔を空ける。
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let result = index.put("library/nginx", "latest", &digest).await.unwrap();
    assert_eq!(
        result, None,
        "ダイジェストが変わっていないので置き換えは発生していないはず"
    );
    let mtime_after_second_put = std::fs::metadata(&index_path).unwrap().modified().unwrap();
    assert_eq!(
        mtime_after_first_put, mtime_after_second_put,
        "ダイジェストが変わらない put で index.json が書き直されている"
    );
}

/// REQ-0025: 取得途中の一時ファイル（`<hex>.tmp.<pid>.<n>`）が `blobs/sha256/` に
/// あっても、参照されない blob の回収は失敗せず、その一時ファイルにも触れない
/// （取得中のものを消すと取得が壊れる）。
#[tokio::test]
async fn gc_skips_temp_files_in_the_blob_directory() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();

    let content = b"orphan blob for gc test".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();

    let temp = root.path().join("blobs").join("sha256").join(format!(
        "{}.tmp.1.0",
        hex::encode(Sha256::digest(b"partial"))
    ));
    std::fs::write(&temp, b"partial download").unwrap();

    let removed = layout.collect_garbage().await.unwrap();

    assert_eq!(removed, vec![digest]);
    assert!(temp.exists(), "取得途中の一時ファイルは回収の対象外");
}

/// REQ-0025: 前回の終了時に取得の途中だった一時ファイルは、起動時に片付ける
/// （残ると保存領域を使い続けるが、どの索引にも載らず退避の対象にならない）。
#[tokio::test]
async fn startup_removes_leftover_temp_files() {
    let root = tempdir().unwrap();
    let blobs = root.path().join("blobs").join("sha256");
    std::fs::create_dir_all(&blobs).unwrap();
    let kept_content = b"completed blob".to_vec();
    let kept = blobs.join(hex::encode(Sha256::digest(&kept_content)));
    std::fs::write(&kept, &kept_content).unwrap();
    let leftover = blobs.join(format!(
        "{}.tmp.7.3",
        hex::encode(Sha256::digest(b"interrupted"))
    ));
    std::fs::write(&leftover, b"interrupted download").unwrap();

    let _layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();

    assert!(!leftover.exists(), "一時ファイルの残骸が消えていない");
    assert!(kept.exists(), "完成した blob を消してはならない");
}

fn blob_exists(root: &std::path::Path, digest: &str) -> bool {
    root.join("blobs/sha256")
        .join(digest.strip_prefix("sha256:").unwrap())
        .exists()
}

/// REQ-0023: アクセス記録は主記憶に持ち、`flush` で永続化する。再起動後も
/// 参照の新旧が保たれる（退避順序が起動のたびに崩れない）。
#[test]
fn access_records_survive_restart_after_flush() {
    use oci_cache::storage::AccessIndex;
    let dir = tempdir().unwrap();
    let path = dir.path().join("index.redb");

    let index = AccessIndex::open(&path).unwrap();
    index.touch("sha256:a", 10);
    index.touch("sha256:b", 20);
    index.touch("sha256:c", 30);
    assert!(index.touch_known("sha256:a")); // a が最も新しくなる
    index.remove("sha256:c");
    index.flush().unwrap();
    drop(index);

    let reopened = AccessIndex::open(&path).unwrap();
    let order: Vec<String> = reopened
        .snapshot()
        .into_iter()
        .map(|record| record.digest)
        .collect();
    assert_eq!(order, vec!["sha256:b".to_string(), "sha256:a".to_string()]);
    assert_eq!(reopened.total_size(), 30);
}

/// REQ-0023: 退避の候補を選んだ後に参照された blob は、連番が変わっているので
/// 削除されない。
#[test]
fn eviction_skips_a_blob_referenced_after_it_was_selected() {
    use oci_cache::storage::AccessIndex;
    let dir = tempdir().unwrap();
    let index = AccessIndex::open(dir.path().join("index.redb")).unwrap();
    index.touch("sha256:a", 10);
    let selected = index.snapshot().remove(0);

    assert!(index.touch_known("sha256:a")); // 選定の後の参照

    assert!(!index.remove_if_unchanged(&selected.digest, selected.seq));
    assert!(index.contains("sha256:a"));
    assert_eq!(index.total_size(), 10);
}

/// REQ-0023: 命中（保存済みの blob の取得）も最終参照時刻を更新する。
/// 最近命中した blob は、保存の順が古くても退避されない。
#[tokio::test]
async fn recently_hit_blob_survives_eviction() {
    let server = MockServer::start().await; // 命中なので上流へは届かない
    let upstream = Upstream::new("docker.io", server.uri());
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(250)).unwrap();
    let repo = "library/nginx";
    let (a, b, c) = (vec![1u8; 100], vec![2u8; 100], vec![3u8; 100]);
    let (da, db, dc) = (digest_of(&a), digest_of(&b), digest_of(&c));

    layout.store_blob(&da, &a).await.unwrap();
    layout.store_blob(&db, &b).await.unwrap();
    layout.get_blob(&upstream, repo, &da).await.unwrap(); // 命中。a が b より新しくなる
    layout.store_blob(&dc, &c).await.unwrap();
    layout.run_maintenance_once().await.unwrap();

    assert!(blob_exists(root.path(), &da), "命中した blob が退避された");
    assert!(!blob_exists(root.path(), &db), "最も古い blob が残っている");
    assert!(blob_exists(root.path(), &dc));
}

/// REQ-0023: 退避は上限ちょうどではなく、上限の 90% まで下げる
/// （上限すれすれで 1 件ずつ退避し続けないため）。
#[tokio::test]
async fn eviction_lowers_usage_to_the_low_watermark() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(1000)).unwrap();
    let mut digests = Vec::new();
    for i in 0..5u8 {
        let content = vec![i; 250];
        let digest = digest_of(&content);
        layout.store_blob(&digest, &content).await.unwrap();
        digests.push(digest);
    }
    assert_eq!(layout.stored_bytes(), 1250);

    let report = layout.run_maintenance_once().await.unwrap();

    // 1250 → 750（900 以下になる最少の件数）。古い 2 件だけが消える。
    assert_eq!(report.evicted, digests[..2].to_vec());
    assert_eq!(layout.stored_bytes(), 750);
}

/// REQ-0023 / REQ-0110: タグから辿れるマニフェストは退避しない（stale 応答と
/// タグ拒否の導出が読む）。どのタグからも辿れないマニフェストは退避する。
/// 保存の経路（`store_blob` / 取得）に関係なく、タグから辿れるかで決まる。
#[tokio::test]
async fn tag_referenced_manifest_is_not_evicted() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(300)).unwrap();
    let tagged = br#"{"schemaVersion":2,"layers":[],"pad":"tagged-manifest"}"#.to_vec();
    let untagged = br#"{"schemaVersion":2,"layers":[],"pad":"untagged-manifest"}"#.to_vec();
    let (d_tagged, d_untagged) = (digest_of(&tagged), digest_of(&untagged));

    layout.store_blob(&d_tagged, &tagged).await.unwrap();
    layout.store_blob(&d_untagged, &untagged).await.unwrap();
    layout
        .put_tag("docker.io", "library/nginx", "latest", &d_tagged)
        .await
        .unwrap();
    for i in 0..3u8 {
        let content = vec![i; 150];
        layout
            .store_blob(&digest_of(&content), &content)
            .await
            .unwrap();
    }
    layout.run_maintenance_once().await.unwrap();

    assert!(
        blob_exists(root.path(), &d_tagged),
        "タグ参照のマニフェストが退避された"
    );
    assert!(
        !blob_exists(root.path(), &d_untagged),
        "未参照のマニフェストが残っている"
    );
}

/// REQ-0074: 起動後の最初の維持管理が、索引を実体から再構成する。実体だけが
/// ある blob（索引が空のまま運用してきた保存領域）を数え、実体の無い記録は
/// 捨てる。
#[tokio::test]
async fn maintenance_reconciles_the_index_with_the_disk() {
    let root = tempdir().unwrap();
    let (a, b) = (vec![1u8; 100], vec![2u8; 100]);
    let (da, db) = (digest_of(&a), digest_of(&b));
    {
        let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
        layout.store_blob(&da, &a).await.unwrap();
        layout.store_blob(&db, &b).await.unwrap();
        layout.flush_access().await.unwrap();
    }
    // 再起動の間に、a の実体が消え、索引に無い c が現れた
    std::fs::remove_file(
        root.path()
            .join("blobs/sha256")
            .join(da.strip_prefix("sha256:").unwrap()),
    )
    .unwrap();
    let c = vec![3u8; 50];
    let dc = digest_of(&c);
    std::fs::write(
        root.path()
            .join("blobs/sha256")
            .join(dc.strip_prefix("sha256:").unwrap()),
        &c,
    )
    .unwrap();

    // 上限を 120 にして、再構成の後の退避で「実体だけにあった c」（最も古い
    // 参照として登録される）が先に選ばれることまで確かめる。
    let layout = Layout::new(root.path(), Some(120)).unwrap();
    assert_eq!(layout.stored_bytes(), 200, "再構成の前は索引の記録のまま");

    let report = layout.run_maintenance_once().await.unwrap();

    assert_eq!(
        report.evicted,
        vec![dc],
        "c（実体だけにあった blob）が最古として退避される"
    );
    assert_eq!(
        layout.stored_bytes(),
        100,
        "残るのは b だけ（a は実体が無く記録も捨てた）"
    );
}

/// REQ-0074: 容量を超えていなければ、維持管理を待っている側は起こされない
/// （命中のたびに維持管理が走らないように）。
#[tokio::test]
async fn within_capacity_does_not_wake_the_maintenance_waiter() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(1000)).unwrap();
    let content = vec![7u8; 100];

    layout
        .store_blob(&digest_of(&content), &content)
        .await
        .unwrap();

    let woke = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        layout.wait_for_maintenance_request(),
    )
    .await;
    assert!(woke.is_err(), "容量内なのに維持管理が起こされた");
}

/// REQ-0074: 容量を超えると、維持管理を待っている側が起こされる。
#[tokio::test]
async fn exceeding_capacity_wakes_the_maintenance_waiter() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(10)).unwrap();
    let content = vec![7u8; 100];

    layout
        .store_blob(&digest_of(&content), &content)
        .await
        .unwrap();

    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        layout.wait_for_maintenance_request(),
    )
    .await
    .expect("容量超過が通知されない");
}

fn manifest_with(config: &[u8], layers: &[&[u8]]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "config": {"digest": digest_of(config), "mediaType": "application/vnd.oci.image.config.v1+json", "size": 0},
        "layers": layers.iter().map(|l| serde_json::json!({
            "digest": digest_of(l), "mediaType": "application/vnd.oci.image.layer.v1.tar", "size": 0
        })).collect::<Vec<_>>(),
    }))
    .unwrap()
}

/// REQ-0025: タグの置換で回収するのは、置き換えられたマニフェストが参照
/// していたもののうち、他から辿れなくなったものだけ。新旧で共有するレイヤー
/// と、タグに載らない（ダイジェストで取得された）無関係な blob は残す。
#[tokio::test]
async fn tag_replacement_collects_only_what_the_old_manifest_released() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let (old_config, new_config) = (b"old config".as_slice(), b"new config".as_slice());
    let (old_layer, shared_layer) = (b"old layer".as_slice(), b"shared layer".as_slice());
    let pinned = b"fetched by digest only".to_vec();
    let old_manifest = manifest_with(old_config, &[old_layer, shared_layer]);
    let new_manifest = manifest_with(new_config, &[shared_layer]);

    for bytes in [
        old_config,
        new_config,
        old_layer,
        shared_layer,
        pinned.as_slice(),
        old_manifest.as_slice(),
        new_manifest.as_slice(),
    ] {
        layout.store_blob(&digest_of(bytes), bytes).await.unwrap();
    }
    layout
        .put_tag("docker.io", "library/app", "v1", &digest_of(&old_manifest))
        .await
        .unwrap();
    layout
        .put_tag("docker.io", "library/app", "v1", &digest_of(&new_manifest))
        .await
        .unwrap();
    layout.collect_pending_garbage().await.unwrap();

    let exists = |bytes: &[u8]| blob_exists(root.path(), &digest_of(bytes));
    assert!(
        !exists(&old_manifest),
        "置換された旧マニフェストが残っている"
    );
    assert!(!exists(old_config), "旧 config が残っている");
    assert!(!exists(old_layer), "旧レイヤーが残っている");
    assert!(exists(shared_layer), "新旧で共有するレイヤーまで消えている");
    assert!(exists(&new_manifest) && exists(new_config));
    assert!(exists(&pinned), "タグと無関係な blob まで回収している");
}

/// REQ-0025: タグの削除でも、そのタグだけが参照していたものを回収する。
#[tokio::test]
async fn removed_tag_releases_its_blobs() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let (config, layer) = (b"config".as_slice(), b"layer".as_slice());
    let manifest = manifest_with(config, &[layer]);
    for bytes in [config, layer, manifest.as_slice()] {
        layout.store_blob(&digest_of(bytes), bytes).await.unwrap();
    }
    layout
        .put_tag("docker.io", "library/app", "v1", &digest_of(&manifest))
        .await
        .unwrap();

    layout
        .remove_tag("docker.io", "library/app", "v1")
        .await
        .unwrap();
    layout.collect_pending_garbage().await.unwrap();

    for bytes in [config, layer, manifest.as_slice()] {
        assert!(!blob_exists(root.path(), &digest_of(bytes)));
    }
}

// ---------------------------------------------------------------------------
// 定期メンテナンス（バックグラウンドのタスク）。REQ-0074 / REQ-0081
// ---------------------------------------------------------------------------

use oci_cache::storage::{spawn_maintenance, MaintenanceSchedule};
use std::sync::Arc;
use std::time::Duration;

/// 条件が満たされるまで待つ（タスクの完了を時間で決め打たない）。
async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what}");
}

/// 周期の処理を実質的に止め（起動直後の 1 回を除く）、通知による起動だけが
/// 働くようにした周期。通知による起動は `min_gap` の経過後だけ許されるため、
/// `min_gap` は 0 にして、通知をすぐ受け付ける。
fn only_notifications() -> MaintenanceSchedule {
    MaintenanceSchedule {
        flush_interval: Duration::from_secs(3600),
        evict_interval: Duration::from_secs(3600),
        housekeeping_interval: Duration::from_secs(3600),
        temp_sweep_interval: Duration::from_secs(3600),
        integrity_interval: Duration::from_secs(3600),
        min_gap: Duration::ZERO,
    }
}

/// 通知による起動を実質的に止め、周期の処理だけが働くようにした周期。
/// （起動から `min_gap` の間、通知は受け付けられない。）
fn only_ticks() -> MaintenanceSchedule {
    MaintenanceSchedule {
        flush_interval: Duration::from_millis(50),
        evict_interval: Duration::from_millis(50),
        housekeeping_interval: Duration::from_millis(50),
        temp_sweep_interval: Duration::from_secs(3600),
        integrity_interval: Duration::from_secs(3600),
        min_gap: Duration::from_secs(3600),
    }
}

/// REQ-0074: 容量を超えると、要求の処理とは別のタスクが退避する。
#[tokio::test]
async fn background_maintenance_evicts_when_capacity_is_exceeded() {
    let root = tempdir().unwrap();
    let layout = Arc::new(Layout::new(root.path(), Some(150)).unwrap());
    let task = spawn_maintenance(Arc::clone(&layout), only_notifications());
    // 起動直後の周期の処理が終わるのを待ってから、超過させる
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (a, b) = (vec![1u8; 100], vec![2u8; 100]);

    layout.store_blob(&digest_of(&a), &a).await.unwrap();
    layout.store_blob(&digest_of(&b), &b).await.unwrap();

    eventually("容量超過の後、退避されない", || {
        !blob_exists(root.path(), &digest_of(&a))
    })
    .await;
    assert!(blob_exists(root.path(), &digest_of(&b)));
    task.abort();
}

/// REQ-0074: 通知が無くても、周期ごとに退避を行う（要求が途絶えている間も、
/// 超過を放置しない）。通知による起動は止めてあるので、周期の処理だけが
/// 退避できる。起動直後の 1 回が済んでから超過させ、2 回目以降の周期で退避
/// されることを確かめる。
#[tokio::test]
async fn background_maintenance_evicts_periodically_without_notification() {
    let root = tempdir().unwrap();
    let layout = Arc::new(Layout::new(root.path(), Some(150)).unwrap());
    let task = spawn_maintenance(Arc::clone(&layout), only_ticks());
    tokio::time::sleep(Duration::from_millis(200)).await; // 起動直後の処理を済ませる
    let (a, b) = (vec![1u8; 100], vec![2u8; 100]);

    layout.store_blob(&digest_of(&a), &a).await.unwrap();
    layout.store_blob(&digest_of(&b), &b).await.unwrap();

    eventually("周期の退避が行われない", || {
        !blob_exists(root.path(), &digest_of(&a))
    })
    .await;
    task.abort();
}

/// REQ-0074: アクセス記録は、周期ごとに永続化される。
#[tokio::test]
async fn background_maintenance_flushes_access_records_periodically() {
    let root = tempdir().unwrap();
    let layout = Arc::new(Layout::new(root.path(), Some(u64::MAX)).unwrap());
    // 退避の周期でも永続化されるため、永続化の周期だけを動かす
    let schedule = MaintenanceSchedule {
        evict_interval: Duration::from_secs(3600),
        housekeeping_interval: Duration::from_secs(3600),
        temp_sweep_interval: Duration::from_secs(3600),
        ..only_ticks()
    };
    let content = vec![5u8; 10];
    // 維持管理を起動する前に確かめる（起動後だと、周期の永続化と競合する）。
    layout
        .store_blob(&digest_of(&content), &content)
        .await
        .unwrap();
    assert!(layout.has_unflushed_access(), "保存の直後は未永続化のはず");
    let task = spawn_maintenance(Arc::clone(&layout), schedule);

    eventually("周期の永続化が行われない", || {
        !layout.has_unflushed_access()
    })
    .await;
    task.abort();
}

/// REQ-0074 / REQ-0081: 長い周期の維持管理が、取得途中の古い残骸を削除する。
/// 通知による起動は無いので、周期の処理だけが削除できる。
#[tokio::test]
async fn background_maintenance_runs_housekeeping_periodically() {
    let root = tempdir().unwrap();
    let layout = Arc::new(Layout::new(root.path(), Some(u64::MAX)).unwrap());
    let task = spawn_maintenance(Arc::clone(&layout), only_ticks());
    let old_temp = root.path().join("blobs/sha256").join(format!(
        "{}.tmp.1.0",
        hex::encode(Sha256::digest(b"periodic"))
    ));
    std::fs::write(&old_temp, b"partial").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&old_temp)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60))
        .unwrap();

    eventually("周期の維持管理が残骸を削除しない", || {
        !old_temp.exists()
    })
    .await;
    task.abort();
}

/// REQ-0074: 作業のタスクが panic しても、維持管理は止まらずに起動し直される。
/// （周期 0 は `tokio::time::interval` が panic する。作業のタスクを panic
/// させるために使う。）
#[tokio::test]
async fn maintenance_task_is_restarted_after_a_panic() {
    let root = tempdir().unwrap();
    let layout = Arc::new(Layout::new(root.path(), Some(u64::MAX)).unwrap());
    let schedule = MaintenanceSchedule {
        flush_interval: Duration::ZERO,
        min_gap: Duration::from_millis(10),
        ..only_notifications()
    };

    let task = spawn_maintenance(layout, schedule);
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert!(!task.is_finished(), "panic の後、維持管理が止まった");
    task.abort();
}

/// REQ-0074 / REQ-0025: タグから外れた内容の回収は、置換の後に別のタスクが
/// 行う（置換の応答では行わない）。
#[tokio::test]
async fn background_maintenance_collects_released_content_after_tag_replacement() {
    let root = tempdir().unwrap();
    let layout = Arc::new(Layout::new(root.path(), Some(u64::MAX)).unwrap());
    let task = spawn_maintenance(Arc::clone(&layout), only_notifications());
    let (old_config, new_config) = (b"old config".as_slice(), b"new config".as_slice());
    let old_manifest = manifest_with(old_config, &[]);
    let new_manifest = manifest_with(new_config, &[]);
    for bytes in [
        old_config,
        new_config,
        old_manifest.as_slice(),
        new_manifest.as_slice(),
    ] {
        layout.store_blob(&digest_of(bytes), bytes).await.unwrap();
    }
    layout
        .put_tag("docker.io", "library/app", "v1", &digest_of(&old_manifest))
        .await
        .unwrap();

    layout
        .put_tag("docker.io", "library/app", "v1", &digest_of(&new_manifest))
        .await
        .unwrap();

    eventually(
        "置換の後、旧マニフェストが回収されない",
        || !blob_exists(root.path(), &digest_of(&old_manifest)),
    )
    .await;
    assert!(!blob_exists(root.path(), &digest_of(old_config)));
    assert!(blob_exists(root.path(), &digest_of(&new_manifest)));
    task.abort();
}

/// REQ-0074: 置換の応答（`put_tag`）自体は回収を行わない。回収は維持管理が
/// 呼ばれて初めて行われる。
#[tokio::test]
async fn tag_replacement_does_not_collect_inside_the_request() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let old_manifest = manifest_with(b"c1", &[]);
    let new_manifest = manifest_with(b"c2", &[]);
    for bytes in [old_manifest.as_slice(), new_manifest.as_slice()] {
        layout.store_blob(&digest_of(bytes), bytes).await.unwrap();
    }
    layout
        .put_tag("docker.io", "library/app", "v1", &digest_of(&old_manifest))
        .await
        .unwrap();
    layout
        .put_tag("docker.io", "library/app", "v1", &digest_of(&new_manifest))
        .await
        .unwrap();

    assert!(
        blob_exists(root.path(), &digest_of(&old_manifest)),
        "置換の応答の中で回収している"
    );
    let report = layout.run_housekeeping_once().await.unwrap();
    assert_eq!(report.collected, vec![digest_of(&old_manifest)]);
}

/// REQ-0074: 取得途中の残骸（古い一時ファイル）だけを削除する。更新されて
/// 間もない（取得中かもしれない）ものには触れない。
#[tokio::test]
async fn housekeeping_removes_only_old_temp_files() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let blobs = root.path().join("blobs/sha256");
    let hex = |seed: &[u8]| hex::encode(Sha256::digest(seed));
    let old_temp = blobs.join(format!("{}.tmp.1.0", hex(b"old")));
    let fresh_temp = blobs.join(format!("{}.tmp.1.1", hex(b"fresh")));
    std::fs::write(&old_temp, b"old partial").unwrap();
    std::fs::write(&fresh_temp, b"fresh partial").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&old_temp)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60))
        .unwrap();

    let report = layout.run_housekeeping_once().await.unwrap();

    assert_eq!(report.temp_files_removed, 1);
    assert!(!old_temp.exists(), "古い一時ファイルが残っている");
    assert!(
        fresh_temp.exists(),
        "取得中かもしれない一時ファイルを消した"
    );
}

/// REQ-0081: 索引ファイルの最適化で、削除で空いた領域が詰まる。
#[test]
fn maintenance_compacts_the_access_index() {
    use oci_cache::storage::AccessIndex;
    let dir = tempdir().unwrap();
    let path = dir.path().join("index.redb");
    let index = AccessIndex::open(&path).unwrap();
    for i in 0..20_000 {
        index.touch(&format!("sha256:{i:064x}"), 1);
    }
    index.flush().unwrap();
    for i in 0..20_000 {
        index.remove(&format!("sha256:{i:064x}"));
    }
    index.flush().unwrap();
    let before = std::fs::metadata(&path).unwrap().len();

    index.compact().unwrap();

    let after = std::fs::metadata(&path).unwrap().len();
    assert!(after < before, "最適化で縮んでいない: {before} → {after}");
}

/// REQ-0081: 最適化の後も、ルーティングメモ（REQ-0106）とタグの再検証状態
/// （REQ-0107）の記録が保たれる。
#[test]
fn index_compaction_keeps_routing_memo_and_tag_state() {
    use oci_cache::storage::{AccessIndex, StoredTagState};
    let dir = tempdir().unwrap();
    let path = dir.path().join("index.redb");
    let index = AccessIndex::open(&path).unwrap();
    index.reset_routes("docker.io");
    index.record_route("acme/tool", "docker.io");
    index.record_tag_state(&StoredTagState {
        upstream: "docker.io".to_string(),
        repository: "acme/tool".to_string(),
        tag: "latest".to_string(),
        digest: digest_of(b"manifest"),
        fetched_at_unix_ms: 1_700_000_000_123,
    });
    for i in 0..5_000 {
        index.touch(&format!("sha256:{i:064x}"), 1);
    }
    index.flush().unwrap();
    for i in 0..5_000 {
        index.remove(&format!("sha256:{i:064x}"));
    }

    // 未永続化の削除を含めて最適化し、開き直す。
    assert!(index.compact().unwrap());
    drop(index);
    let index = AccessIndex::open(&path).unwrap();

    let routing = index.load_routing().unwrap();
    assert_eq!(routing.fingerprint.as_deref(), Some("docker.io"));
    assert_eq!(
        routing.entries,
        vec![("acme/tool".to_string(), "docker.io".to_string())]
    );
    let tags = index.load_tag_states().unwrap();
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].tag, "latest");
    assert_eq!(tags[0].fetched_at_unix_ms, 1_700_000_000_123);
}

/// REQ-0027: 設定ファイルの `[storage] capacity` が、保存領域の上限として
/// 使われる。省略した時は REQ-0026 の既定（全容量の 50%）のまま。
#[test]
fn storage_capacity_from_the_config_file_is_applied() {
    use oci_cache::config::Config;
    use oci_cache::server::AppState;

    let dir = tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let data = dir.path().join("data");
    std::fs::write(
        &config_path,
        format!(
            "[storage]\npath = \"{}\"\ncapacity = \"3MiB\"\n",
            data.display()
        ),
    )
    .unwrap();
    let config = Config::load(&config_path).unwrap();
    assert_eq!(config.storage_capacity, Some(3 << 20));

    let state = AppState::from_config(&config).unwrap();
    assert_eq!(state.layout().capacity_bytes(), 3 << 20);

    std::fs::write(
        &config_path,
        format!(
            "[storage]\npath = \"{}\"\n",
            dir.path().join("other").display()
        ),
    )
    .unwrap();
    let default_state = AppState::from_config(&Config::load(&config_path).unwrap()).unwrap();
    assert_eq!(
        default_state.layout().capacity_bytes(),
        filesystem_capacity(dir.path()).unwrap() / 2
    );
}

/// REQ-0023: 開いてから記録するまでの間に退避・回収で実体が消えていた場合、
/// 実体の無い記録を作らない（使用量の合計が実際より大きくなり、実在の blob を
/// 余分に退避してしまう）。
#[tokio::test]
async fn recording_a_hit_does_not_create_a_record_for_a_vanished_blob() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = vec![9u8; 100];
    let digest = digest_of(&content);

    // 実体が無い（退避されたばかり）digest の命中を記録する
    layout.record_hit(&digest, 100).await;
    assert_eq!(layout.stored_bytes(), 0, "実体の無い記録を作った");

    // 実体があれば記録する
    layout.store_blob(&digest, &content).await.unwrap();
    layout.record_hit(&digest, 100).await;
    assert_eq!(layout.stored_bytes(), 100);
}

/// REQ-0081: 長い周期の維持管理（`run_housekeeping_once`）が、索引ファイルの
/// 最適化まで行う。削除で空いた領域が詰まり、ファイルが縮む。
#[tokio::test]
async fn housekeeping_runs_the_index_compaction() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    // 索引に多数の記録を作ってから、実体ごと消す（回収の対象ではなく、実体の
    // 無い記録を維持管理の再構成が捨てる形で空きを作る）
    let mut digests = Vec::new();
    for i in 0..3000u32 {
        let content = i.to_le_bytes().to_vec();
        let digest = digest_of(&content);
        layout.store_blob(&digest, &content).await.unwrap();
        digests.push(digest);
    }
    layout.flush_access().await.unwrap();
    for digest in &digests {
        std::fs::remove_file(
            root.path()
                .join("blobs/sha256")
                .join(digest.strip_prefix("sha256:").unwrap()),
        )
        .unwrap();
    }
    layout.run_maintenance_once().await.unwrap(); // 再構成が実体の無い記録を捨てる
    let before = std::fs::metadata(root.path().join("index.redb"))
        .unwrap()
        .len();

    let report = layout.run_housekeeping_once().await.unwrap();

    let after = std::fs::metadata(root.path().join("index.redb"))
        .unwrap()
        .len();
    assert!(report.index_compacted, "最適化が行われていない");
    assert!(after < before, "ファイルが縮んでいない: {before} → {after}");
}

/// #23 L5: 保存先を別の担い手が開いているとき、組み立ては panic ではなく
/// 原因の分かるエラーを返す（実行ファイルはこれをエラー終了にする）。
#[test]
fn assembling_state_on_a_locked_storage_root_returns_an_error() {
    use oci_cache::routing::RoutingConfig;
    use oci_cache::server::{AppState, StartupError};

    let dir = tempfile::tempdir().unwrap();
    let _first =
        AppState::try_new(RoutingConfig::default(), dir.path()).expect("最初の組み立ては成功する");

    let second = AppState::try_new(RoutingConfig::default(), dir.path());
    match second {
        // 拒否リストを最初に開くので、他が使っていることはここで分かる（REQ-0105）。
        Err(err @ StartupError::DenyList { .. }) => {
            let message = err.to_string();
            assert!(message.contains("denylist.redb"), "{message}");
            assert!(
                message.contains("別のプロセスが使っているか、書き込めない"),
                "{message}"
            );
        }
        Err(other) => panic!("拒否リストのエラーを期待した: {other}"),
        Ok(_) => panic!("同じ保存先を二重に開けてはならない"),
    }
}

/// REQ-0074: 維持管理の既定の周期（要求の measures と同じ値）。
#[test]
fn maintenance_default_schedule_matches_the_requirement() {
    let schedule = MaintenanceSchedule::default();
    assert_eq!(schedule.flush_interval, Duration::from_secs(30));
    assert_eq!(schedule.evict_interval, Duration::from_secs(60));
    assert_eq!(
        schedule.housekeeping_interval,
        Duration::from_secs(6 * 60 * 60)
    );
    assert_eq!(
        schedule.temp_sweep_interval,
        Duration::from_secs(60 * 60),
        "取得途中の残骸の掃除は 1 時間ごと"
    );
    assert_eq!(schedule.min_gap, Duration::from_secs(10));
}

/// REQ-0074: 退避は上限の 90 パーセントまで下げる。1 件 10 バイトの blob で
/// 刻みを細かくし、89 や 91 パーセントでは件数が変わるようにして境界を確かめる。
#[tokio::test]
async fn eviction_stops_exactly_at_ninety_percent_of_capacity() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(1000)).unwrap();
    for i in 0..101u8 {
        let mut content = vec![0u8; 10];
        content[0] = i;
        layout
            .store_blob(&digest_of(&content), &content)
            .await
            .unwrap();
    }
    assert_eq!(layout.stored_bytes(), 1010);

    let report = layout.run_maintenance_once().await.unwrap();

    assert_eq!(report.evicted.len(), 11);
    assert_eq!(layout.stored_bytes(), 900);
}

/// REQ-0074: 取得途中かもしれない一時ファイルは、1 時間を境に残骸として消す。
#[tokio::test]
async fn temp_files_become_stale_after_one_hour() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let blobs = root.path().join("blobs/sha256");
    let hex = |seed: &[u8]| hex::encode(Sha256::digest(seed));
    let age = |name: &str, seed: &[u8], minutes: u64| {
        let path = blobs.join(format!("{}.tmp.{name}", hex(seed)));
        std::fs::write(&path, b"partial").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(minutes * 60))
            .unwrap();
        path
    };
    let younger = age("1.0", b"younger", 59);
    let older = age("1.1", b"older", 61);

    layout.run_housekeeping_once().await.unwrap();

    assert!(younger.exists(), "59 分前の一時ファイルを消した");
    assert!(!older.exists(), "61 分前の一時ファイルが残っている");
}

/// REQ-0074（CodeRabbit 指摘）: 先頭の候補が消せなくても、退避は次の候補へ進む。
/// 止まると、他に消せるものがあっても容量を下げられないまま周期ごとに同じ所で失敗する。
#[tokio::test]
async fn eviction_continues_past_a_candidate_that_cannot_be_removed() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(1000)).unwrap();
    let mut digests = Vec::new();
    for i in 0..5u8 {
        let content = vec![i; 250];
        let digest = digest_of(&content);
        layout.store_blob(&digest, &content).await.unwrap();
        digests.push(digest);
    }
    // 最古の blob を、unlink できないもの（ディレクトリ）に差し替える
    let stuck = root
        .path()
        .join("blobs/sha256")
        .join(digests[0].trim_start_matches("sha256:"));
    std::fs::remove_file(&stuck).unwrap();
    std::fs::create_dir(&stuck).unwrap();

    let report = layout.run_maintenance_once().await.unwrap();

    assert_eq!(report.evicted, digests[1..3].to_vec());
    assert!(stuck.exists(), "消せなかった候補は残る");
}

/// REQ-0074 / REQ-0081（CodeRabbit 指摘）: 回収が失敗し続けても、同じ周期の残骸の削除と
/// 索引の最適化は行われる。
#[tokio::test]
async fn housekeeping_runs_the_other_steps_when_collection_fails() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let old_manifest = manifest_with(b"c1", &[]);
    let new_manifest = manifest_with(b"c2", &[]);
    for bytes in [old_manifest.as_slice(), new_manifest.as_slice()] {
        layout.store_blob(&digest_of(bytes), bytes).await.unwrap();
    }
    for manifest in [&old_manifest, &new_manifest] {
        layout
            .put_tag("docker.io", "library/app", "v1", &digest_of(manifest))
            .await
            .unwrap();
    }
    // 回収の対象（置き換えられた古いマニフェスト）を、unlink できないものに差し替える
    let stuck = root
        .path()
        .join("blobs/sha256")
        .join(digest_of(&old_manifest).trim_start_matches("sha256:"));
    std::fs::remove_file(&stuck).unwrap();
    std::fs::create_dir(&stuck).unwrap();
    let old_temp = root.path().join("blobs/sha256").join(format!(
        "{}.tmp.1.0",
        hex::encode(Sha256::digest(b"leftover"))
    ));
    std::fs::write(&old_temp, b"partial").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&old_temp)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60))
        .unwrap();

    let result = layout.run_housekeeping_once().await;

    assert!(result.is_err(), "回収の失敗は呼び出し側に返る");
    assert!(
        !old_temp.exists(),
        "回収の失敗で、古い一時ファイルの削除が飛ばされた"
    );
}

/// REQ-0074（Opus 指摘）: 削除が全体的に失敗した周期でも、参照の順序は失われない。
/// 復旧後の退避は、失敗の前と同じく古い順に消す。
#[tokio::test]
async fn failed_eviction_keeps_the_reference_order() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(1000)).unwrap();
    let mut blobs = Vec::new();
    for i in 0..5u8 {
        let content = vec![i; 250];
        let digest = digest_of(&content);
        layout.store_blob(&digest, &content).await.unwrap();
        blobs.push((digest, content));
    }
    let path_of = |digest: &str| {
        root.path()
            .join("blobs/sha256")
            .join(digest.trim_start_matches("sha256:"))
    };
    // 最新の 1 件（退避しない）以外の全てを、unlink できないものにする
    for (digest, _) in &blobs[..4] {
        std::fs::remove_file(path_of(digest)).unwrap();
        std::fs::create_dir(path_of(digest)).unwrap();
    }
    assert!(layout.run_maintenance_once().await.is_err());

    // 復旧する
    for (digest, content) in &blobs[..4] {
        std::fs::remove_dir(path_of(digest)).unwrap();
        std::fs::write(path_of(digest), content).unwrap();
    }
    let report = layout.run_maintenance_once().await.unwrap();

    let oldest_two: Vec<String> = blobs[..2]
        .iter()
        .map(|(digest, _)| digest.clone())
        .collect();
    assert_eq!(report.evicted, oldest_two);
}

// --- REQ-0077: 保存内容の抜き取り検査 ---

/// REQ-0077: 保存済みの blob のファイルを書き換えて壊すと、検査が削除して
/// 破損の累計カウンタが増える。次に要求された時は、サーバ経由で上流から
/// 取り直して正しい内容を返す。
#[tokio::test]
async fn corrupted_blob_is_removed_and_refetched_through_the_server() {
    use axum::body::Body;
    use axum::http::{Request as HttpRequest, StatusCode};
    use oci_cache::routing::RoutingConfig;
    use oci_cache::server::{build_router_shared, AppState};
    use tower::ServiceExt;

    let server = MockServer::start().await;
    let repo = "library/nginx";
    let content = b"healthy blob content for integrity sampling".to_vec();
    let digest = digest_of(&content);
    register_anonymous_v2(&server).await;
    register_blob(&server, repo, &digest, &content).await;

    let root = tempdir().unwrap();
    let config = RoutingConfig {
        upstreams: vec![Upstream::new("docker.io", server.uri())],
        ..Default::default()
    };
    let state = Arc::new(AppState::new(config, root.path()));
    let app = build_router_shared(Arc::clone(&state));

    let get = |uri: String| {
        let app = app.clone();
        async move {
            let request = HttpRequest::builder().uri(uri).body(Body::empty()).unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, body.to_vec())
        }
    };
    let corrupted_total = || {
        let app = app.clone();
        async move {
            let request = HttpRequest::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let text = String::from_utf8(
                axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            text.lines()
                .find_map(|line| {
                    line.strip_prefix("oci_cache_integrity_corrupted_total ")?
                        .trim()
                        .parse::<f64>()
                        .ok()
                })
                .expect("oci_cache_integrity_corrupted_total がメトリクスに無い")
        }
    };

    let uri = format!("/v2/{repo}/blobs/{digest}?ns=docker.io");
    let (status, body) = get(uri.clone()).await;
    assert_eq!((status, body), (StatusCode::OK, content.clone()));

    let stored = state.layout().blob_path(&digest).unwrap();
    std::fs::write(&stored, b"bit rot: the stored bytes were altered").unwrap();
    // 破損の件数は report で厳密に確かめる。メトリクスの記録先はプロセスで 1 つで、
    // 同じファイルの他の検査テストも並行して増やすため、/metrics は「系列が出ていて、
    // 自分の分だけは増えた」ことだけを確かめる。
    let before = corrupted_total().await;

    let report = state
        .layout()
        .verify_integrity_once(u64::MAX)
        .await
        .unwrap();
    assert_eq!(report.corrupted, vec![digest.clone()]);
    assert!(!stored.exists(), "破損した blob が削除されていない");
    assert!(
        corrupted_total().await >= before + 1.0,
        "破損の累計カウンタが増えていない"
    );

    let requests_before = server.received_requests().await.unwrap().len();
    let (status, body) = get(uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, content, "取り直した内容が正しくない");
    assert!(
        server.received_requests().await.unwrap().len() > requests_before,
        "破損した blob が上流から取り直されていない"
    );
}

/// REQ-0077: 正常な内容は削除されない。
#[tokio::test]
async fn integrity_sampling_keeps_intact_content() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let a = b"intact content a".to_vec();
    let b = b"intact content b".to_vec();
    layout.store_blob(&digest_of(&a), &a).await.unwrap();
    layout.store_blob(&digest_of(&b), &b).await.unwrap();

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert_eq!(report.checked, 2);
    assert!(report.corrupted.is_empty());
    assert!(blob_exists(root.path(), &digest_of(&a)));
    assert!(blob_exists(root.path(), &digest_of(&b)));
}

/// REQ-0077: 1 回の検査量は上限で止まり、次回は未検査のものから続ける。
/// 壊した 3 件目は、1 回目では読まれず、2 回目で見つかる。
#[tokio::test]
async fn integrity_sampling_stops_at_the_limit_and_continues_next_time() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    // 1 件 10 バイト。上限 20 バイトなら 1 回に 2 件まで読む。
    let contents: Vec<Vec<u8>> = (0..3u8).map(|n| vec![n; 10]).collect();
    for content in &contents {
        layout
            .store_blob(&digest_of(content), content)
            .await
            .unwrap();
    }
    // 未検査どうしの順は起動ごとに変わるので、どれが先に読まれるかは決め打たず、
    // 3 件とも壊しておく。1 回目は 2 件まで、2 回目は残りの 1 件を見つける。
    for content in &contents {
        std::fs::write(layout.blob_path(&digest_of(content)).unwrap(), b"altered").unwrap();
    }

    let first = layout.verify_integrity_once(20).await.unwrap();
    assert_eq!(first.checked, 2, "上限を超えて読んでいる");
    assert_eq!(first.checked_bytes, 14, "壊した後の 7 バイト × 2 件");
    assert_eq!(first.corrupted.len(), 2);

    let second = layout.verify_integrity_once(20).await.unwrap();
    assert_eq!(second.corrupted.len(), 1, "続きから検査していない");
    assert!(!first.corrupted.contains(&second.corrupted[0]));
    for content in &contents {
        assert!(!blob_exists(root.path(), &digest_of(content)));
    }
}

/// REQ-0077: 上限より大きい 1 件でも、先頭なら読む（読まないと永久に検査されない）。
#[tokio::test]
async fn integrity_sampling_reads_an_oversized_first_item() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = vec![7u8; 100];
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    std::fs::write(layout.blob_path(&digest).unwrap(), vec![8u8; 100]).unwrap();

    let report = layout.verify_integrity_once(10).await.unwrap();

    assert_eq!(report.corrupted, vec![digest]);
}

/// REQ-0077: 検査が、マニフェストと blob の破損を削除し、アクセス記録からも外す。
/// 取得途中の一時ファイルは対象外。
#[tokio::test]
async fn integrity_sampling_removes_corrupted_manifests_and_blobs() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let layer = b"layer".to_vec();
    let manifest = manifest_with(b"config", &[&layer]);
    let layer_digest = digest_of(&layer);
    let manifest_digest = digest_of(&manifest);
    layout.store_blob(&layer_digest, &layer).await.unwrap();
    layout
        .store_blob(&manifest_digest, &manifest)
        .await
        .unwrap();
    assert!(layout.stored_bytes() > 0);
    std::fs::write(layout.blob_path(&manifest_digest).unwrap(), b"{}").unwrap();
    std::fs::write(layout.blob_path(&layer_digest).unwrap(), b"altered").unwrap();
    let temp = root.path().join("blobs/sha256").join(format!(
        "{}.tmp.1.0",
        hex::encode(Sha256::digest(b"in flight"))
    ));
    std::fs::write(&temp, b"partial download").unwrap();

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    let mut corrupted = report.corrupted.clone();
    corrupted.sort();
    let mut expected = vec![manifest_digest.clone(), layer_digest.clone()];
    expected.sort();
    assert_eq!(corrupted, expected);
    assert!(!blob_exists(root.path(), &manifest_digest));
    assert!(!blob_exists(root.path(), &layer_digest));
    assert_eq!(layout.stored_bytes(), 0, "アクセス記録から外れていない");
    assert!(temp.exists(), "取得途中の一時ファイルは対象外");
}

/// REQ-0077: 未検査どうしの巡回の開始位置は起動ごとに変わり、1 回の検査量が
/// 少なくても、順に回れば全件が検査される（頻繁な再起動で後ろの blob が
/// 永久に検査されない、ということが無い）。
#[tokio::test]
async fn integrity_sampling_rotates_unchecked_start_between_runs() {
    let contents: Vec<Vec<u8>> = (0..40u8).map(|n| vec![n; 10]).collect();
    let mut first_picked = std::collections::HashSet::new();
    for round in 0..12 {
        let root = tempdir().unwrap();
        let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
        for content in &contents {
            layout
                .store_blob(&digest_of(content), content)
                .await
                .unwrap();
            std::fs::write(layout.blob_path(&digest_of(content)).unwrap(), b"x").unwrap();
        }
        // 全件を壊してあるので、1 件だけ読む回の破損が、最初に選ばれたもの。
        let first = layout.verify_integrity_once(1).await.unwrap();
        assert_eq!(first.corrupted.len(), 1);
        first_picked.insert(first.corrupted[0].clone());
        if round == 0 {
            // 1 件ずつ続ければ全件に届く。
            let mut all = first.corrupted.clone();
            for _ in 0..contents.len() - 1 {
                all.extend(layout.verify_integrity_once(1).await.unwrap().corrupted);
            }
            all.sort();
            all.dedup();
            assert_eq!(all.len(), contents.len());
        }
    }
    assert!(
        first_picked.len() > 1,
        "起動が変わっても、毎回同じ blob から検査している"
    );
}

/// REQ-0077: 検査が 1 件を読んでいる最中も、アクセス記録の書き出しは進む（検査が
/// 他の維持管理を止めない）。検査の読み込みを差し込み口で止めて「読んでいる最中」
/// の状態を作り、その間に書き出しが済むことを確かめる（時間では判定しない）。
#[tokio::test]
async fn integrity_sampling_does_not_block_other_maintenance() {
    use oci_cache::storage::IntegrityStage;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    let root = tempdir().unwrap();
    let mut layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let slow = b"blob that the sampler is reading".to_vec();
    let slow_digest = digest_of(&slow);
    layout.store_blob(&slow_digest, &slow).await.unwrap();
    layout.flush_access().await.unwrap();

    let (reading_tx, reading_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = std::sync::Mutex::new(release_rx);
    let finished = Arc::new(AtomicBool::new(false));
    let finished_in_hook = Arc::clone(&finished);
    let armed = AtomicBool::new(false);
    layout.set_integrity_hook(Arc::new(move |stage, _| match stage {
        // 最初の 1 件だけ止める（以降の周期では素通しにする）。
        IntegrityStage::Reading if !armed.swap(true, Ordering::SeqCst) => {
            reading_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
        }
        IntegrityStage::Reading => {}
        IntegrityStage::Hashed => finished_in_hook.store(true, Ordering::SeqCst),
        IntegrityStage::Removing | IntegrityStage::Quarantined => {}
    }));
    let layout = Arc::new(layout);
    let schedule = MaintenanceSchedule {
        flush_interval: Duration::from_millis(50),
        evict_interval: Duration::from_secs(3600),
        housekeeping_interval: Duration::from_secs(3600),
        temp_sweep_interval: Duration::from_secs(3600),
        integrity_interval: Duration::from_millis(20),
        min_gap: Duration::from_secs(3600),
    };
    let task = spawn_maintenance(Arc::clone(&layout), schedule);

    // 検査が読み込みの途中で止まるまで待つ（待機の上限は失敗の検出のためだけ）。
    tokio::task::spawn_blocking(move || {
        reading_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("検査が読み込みを始めない");
        reading_rx
    })
    .await
    .unwrap();

    let content = vec![5u8; 10];
    layout
        .store_blob(&digest_of(&content), &content)
        .await
        .unwrap();
    assert!(layout.has_unflushed_access());
    eventually(
        "検査の最中に、アクセス記録が書き出されない",
        || !layout.has_unflushed_access(),
    )
    .await;
    assert!(
        !finished.load(Ordering::SeqCst),
        "検査が先に終わっている（独立性を確かめられない）"
    );

    release_tx.send(()).unwrap();
    // 後始末のため、読み込みが終わるのを待ってから止める。
    eventually("検査が終わらない", || {
        finished.load(Ordering::SeqCst)
    })
    .await;
    task.abort();
}

/// 検査の差し込み口の使い方: `stage` に達した時に `action(digest)` を行う。
fn hook_at(
    stage: oci_cache::storage::IntegrityStage,
    action: impl Fn(&str) + Send + Sync + 'static,
) -> oci_cache::storage::IntegrityHook {
    Arc::new(move |current, digest| {
        if current == stage {
            action(digest);
        }
    })
}

/// REQ-0077: 読んでから削除するまでの間に、同じダイジェストの正常な実体が再取得されて
/// 置き換わっていたら、古い検査結果で消さない（破損にも数えない）。
#[tokio::test]
async fn integrity_sampling_keeps_an_entry_replaced_after_it_was_read() {
    use oci_cache::storage::IntegrityStage;

    let root = tempdir().unwrap();
    let mut layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = b"content that gets refetched while being checked".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    let path = layout.blob_path(&digest).unwrap();
    std::fs::write(&path, b"bit rot").unwrap();
    // 読み終えた直後に、保存と同じ手順（一時ファイル → rename）で正常な実体に置き換える。
    let (replace_path, healthy) = (path.clone(), content.clone());
    layout.set_integrity_hook(hook_at(IntegrityStage::Hashed, move |_| {
        let tmp = replace_path.with_extension("tmp.refetch");
        std::fs::write(&tmp, &healthy).unwrap();
        std::fs::rename(&tmp, &replace_path).unwrap();
    }));

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert!(report.corrupted.is_empty(), "置き換えられた実体を数えた");
    assert_eq!(std::fs::read(&path).unwrap(), content, "正常な実体を消した");
    assert!(layout.stored_bytes() > 0, "アクセス記録まで外した");
}

/// REQ-0077: 破損の判定の後、削除の直前に正常な実体へ置き換わっても、それを消さない。
/// パスで確認してから unlink する方式では、確認と削除の間のこの置き換えを防げない。
#[tokio::test]
async fn integrity_sampling_keeps_an_entry_replaced_just_before_removal() {
    use oci_cache::storage::IntegrityStage;

    let root = tempdir().unwrap();
    let mut layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = b"content refetched right before removal".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    let path = layout.blob_path(&digest).unwrap();
    std::fs::write(&path, b"bit rot").unwrap();
    let before = layout.stored_bytes();
    let (replace_path, healthy) = (path.clone(), content.clone());
    layout.set_integrity_hook(hook_at(IntegrityStage::Removing, move |_| {
        let tmp = replace_path.with_extension("tmp.refetch");
        std::fs::write(&tmp, &healthy).unwrap();
        std::fs::rename(&tmp, &replace_path).unwrap();
    }));

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert!(report.corrupted.is_empty(), "置き換えられた実体を数えた");
    assert_eq!(std::fs::read(&path).unwrap(), content, "正常な実体を消した");
    assert_eq!(layout.stored_bytes(), before, "アクセス記録を戻していない");
    let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().contains(".quarantine."))
        .collect();
    assert!(leftovers.is_empty(), "隔離名が残った: {leftovers:?}");
}

/// REQ-0077: 隔離中のファイルを、一時ファイルの掃除（古い更新時刻のものを消す）が
/// 消してはならない。rename は更新時刻を変えないため、置き換わった古い正常な実体
/// （更新時刻が 2 時間前）が隔離名のまま掃除に消されると、正常な実体を失う。
#[tokio::test]
async fn integrity_sampling_quarantine_survives_temp_file_cleanup() {
    use oci_cache::storage::IntegrityStage;

    let root = tempdir().unwrap();
    let mut layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = b"healthy content that is old".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    let path = layout.blob_path(&digest).unwrap();
    std::fs::write(&path, b"bit rot").unwrap();
    let (replace_path, healthy) = (path.clone(), content.clone());
    let shared: Arc<std::sync::OnceLock<Arc<Layout>>> = Arc::default();
    let shared_in_hook = Arc::clone(&shared);
    layout.set_integrity_hook(Arc::new(move |stage, _| match stage {
        // 破損の判定の後、隔離の直前に、2 時間前に作られた正常な実体へ置き換える。
        IntegrityStage::Removing => {
            let tmp = replace_path.with_extension("swap");
            std::fs::write(&tmp, &healthy).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&tmp)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60))
                .unwrap();
            std::fs::rename(&tmp, &replace_path).unwrap();
        }
        // 隔離した後、確認の前に、別の維持管理が一時ファイルの掃除を行う。
        IntegrityStage::Quarantined => {
            let layout = Arc::clone(shared_in_hook.get().unwrap());
            std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        layout.run_housekeeping_once().await.unwrap();
                    });
            })
            .join()
            .unwrap();
        }
        _ => {}
    }));
    let layout = Arc::new(layout);
    shared.set(Arc::clone(&layout)).ok().unwrap();

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert!(report.corrupted.is_empty(), "置き換えられた実体を数えた");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        content,
        "掃除が隔離中の正常な実体を消した"
    );
}

/// REQ-0077: 異常終了で取り残された隔離ファイルは、次の検査の開始時に消える。
#[tokio::test]
async fn integrity_sampling_removes_leftover_quarantine_files() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = b"healthy".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    let path = layout.blob_path(&digest).unwrap();
    let leftover = path.with_file_name(format!(
        "{}.quarantine.1234.0",
        path.file_name().unwrap().to_string_lossy()
    ));
    std::fs::write(&leftover, b"orphan").unwrap();

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert!(!leftover.exists(), "取り残しの隔離ファイルが残った");
    assert!(path.exists(), "通常の実体を消した");
    assert_eq!(report.checked, 1, "隔離ファイルを blob として検査した");
}

/// REQ-0077: sha512 で保存された内容も検査する（破損は削除し、正常なものは残す）。
#[tokio::test]
async fn integrity_sampling_covers_sha512_content() {
    use sha2::Sha512;

    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let dir = root.path().join("blobs/sha512");
    std::fs::create_dir_all(&dir).unwrap();
    let healthy = b"healthy sha512 content".to_vec();
    let broken = b"sha512 content that rots".to_vec();
    let hex_of = |bytes: &[u8]| hex::encode(Sha512::digest(bytes));
    std::fs::write(dir.join(hex_of(&healthy)), &healthy).unwrap();
    std::fs::write(dir.join(hex_of(&broken)), b"altered").unwrap();

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert_eq!(report.checked, 2);
    assert_eq!(
        report.corrupted,
        vec![format!("sha512:{}", hex_of(&broken))]
    );
    assert!(dir.join(hex_of(&healthy)).exists(), "正常な内容を消した");
    assert!(!dir.join(hex_of(&broken)).exists(), "破損を削除していない");
}

/// REQ-0077 / REQ-0023: 実体の削除に失敗したら、外した記録（サイズ）を戻す。
/// 戻さないと、実体が残ったまま使用量から漏れ、容量の退避が働かない。
/// 失敗した削除は、破損として数えない。
#[tokio::test]
async fn integrity_sampling_restores_the_record_when_removal_fails() {
    use oci_cache::storage::IntegrityStage;

    let root = tempdir().unwrap();
    let mut layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = b"content whose removal fails".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    let path = layout.blob_path(&digest).unwrap();
    std::fs::write(&path, b"bit rot").unwrap();
    let before = layout.stored_bytes();
    assert!(before > 0);
    // 削除の直前に、ファイルを（中身のある）ディレクトリへ差し替えて、削除を失敗させる。
    let blocked = path.clone();
    layout.set_integrity_hook(hook_at(IntegrityStage::Removing, move |_| {
        std::fs::remove_file(&blocked).unwrap();
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("keep"), b"x").unwrap();
    }));

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert!(report.corrupted.is_empty(), "削除できていないのに数えた");
    assert_eq!(layout.stored_bytes(), before, "外した記録を戻していない");
}

/// REQ-0077: 破損の件数は、実体を実際に削除できた時だけ数える。判定の後に
/// 退避・回収が先に消していたものは数えない。
#[tokio::test]
async fn integrity_sampling_does_not_count_what_was_already_gone() {
    use oci_cache::storage::IntegrityStage;

    let root = tempdir().unwrap();
    let mut layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = b"content removed by someone else".to_vec();
    let digest = digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();
    let path = layout.blob_path(&digest).unwrap();
    std::fs::write(&path, b"bit rot").unwrap();
    let gone = path.clone();
    layout.set_integrity_hook(hook_at(IntegrityStage::Removing, move |_| {
        std::fs::remove_file(&gone).unwrap();
    }));

    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();

    assert!(report.corrupted.is_empty(), "既に無いものを数えた");
}

/// REQ-0077 / REQ-0025: 現役のタグのマニフェストを検査が壊れたものとして消した後に、
/// 回収が「辿れない」を「参照されていない」と取り違えて、別のタグと共有している
/// レイヤーを消してはならない。辿れない間は回収を見送り、辿れるようになったら行う。
#[tokio::test]
async fn gc_defers_when_a_live_tag_manifest_was_removed_by_the_sampler() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let (shared, old_only) = (b"shared layer".as_slice(), b"old only layer".as_slice());
    let old = manifest_with(b"old config", &[old_only, shared]);
    let new = manifest_with(b"new config", &[]);
    let other = manifest_with(b"other config", &[shared]);
    for bytes in [
        shared,
        old_only,
        b"old config",
        b"new config",
        b"other config",
        old.as_slice(),
        new.as_slice(),
        other.as_slice(),
    ] {
        layout.store_blob(&digest_of(bytes), bytes).await.unwrap();
    }
    let put = |repository: &'static str, manifest: &[u8]| {
        let digest = digest_of(manifest);
        let layout = &layout;
        async move {
            layout
                .put_tag("docker.io", repository, "v1", &digest)
                .await
                .unwrap()
        }
    };
    put("library/app", &old).await;
    put("library/other", &other).await;
    // 置換で、旧マニフェストが回収待ちになる。
    put("library/app", &new).await;
    // 現役の別タグのマニフェストが壊れ、検査に消される。
    std::fs::write(layout.blob_path(&digest_of(&other)).unwrap(), b"{}").unwrap();
    let report = layout.verify_integrity_once(u64::MAX).await.unwrap();
    assert_eq!(report.corrupted, vec![digest_of(&other)]);

    let collected = layout.collect_pending_garbage().await.unwrap();

    assert!(collected.is_empty(), "辿れないのに回収した: {collected:?}");
    assert!(
        blob_exists(root.path(), &digest_of(shared)),
        "別のタグと共有しているレイヤーを消した"
    );
    assert!(blob_exists(root.path(), &digest_of(&old)));
    // 全件の回収も同様に見送る。
    assert!(layout.collect_garbage().await.unwrap().is_empty());
    assert!(blob_exists(root.path(), &digest_of(shared)));

    // 取り直されて辿れるようになれば、先送りした回収が行われる。
    layout.store_blob(&digest_of(&other), &other).await.unwrap();
    layout.collect_pending_garbage().await.unwrap();
    assert!(!blob_exists(root.path(), &digest_of(old_only)));
    assert!(!blob_exists(root.path(), &digest_of(&old)));
    assert!(blob_exists(root.path(), &digest_of(shared)));
}

/// REQ-0104 / REQ-0071: タグから内容を導出する時、タグが指すマニフェストが無い・
/// 読めない、または Image Index の子が読めない場合は、部分的な結果を返さず誤りにする
/// （拒否から漏れるものが出るため）。保存されていない子は、選ばれなかった
/// プラットフォームのものなので、誤りにしない。
#[tokio::test]
async fn tag_contents_fails_when_the_derivation_cannot_follow_a_reference() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();

    // 1. タグが直接指すマニフェストが無い。
    let lost = manifest_with(b"c1", &[b"l1"]);
    layout
        .put_tag("docker.io", "library/lost", "1", &digest_of(&lost))
        .await
        .unwrap();
    assert!(tag_contents(&layout, "library/lost", "1").await.is_err());

    // 2. Image Index の子が、保存されているが壊れている。
    let child = manifest_with(b"c2", &[b"l2"]);
    let stored_missing_child = digest_of(b"never cached platform");
    let index = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "manifests": [
            {"digest": digest_of(&child), "mediaType": "x", "size": 0},
            {"digest": stored_missing_child, "mediaType": "x", "size": 0},
        ],
    }))
    .unwrap();
    layout.store_blob(&digest_of(&index), &index).await.unwrap();
    layout
        .put_tag("docker.io", "library/idx", "1", &digest_of(&index))
        .await
        .unwrap();
    // 子が保存されていない（選ばれなかったプラットフォーム）だけなら、導出できる。
    let contents = tag_contents(&layout, "library/idx", "1")
        .await
        .unwrap()
        .unwrap();
    assert!(contents.manifests.contains(&digest_of(&child)));
    // 保存されているのに解釈できない子があれば、誤りにする。
    layout.store_blob(&digest_of(&child), &child).await.unwrap();
    std::fs::write(layout.blob_path(&digest_of(&child)).unwrap(), b"not json").unwrap();
    assert!(tag_contents(&layout, "library/idx", "1").await.is_err());
}

/// REQ-0077: 周期（6 時間。独立した検査のタスク）と 1 回の検査量（1 GiB）が
/// 要求の measures と一致する。
#[test]
fn integrity_sampling_defaults_match_the_requirement() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    assert_eq!(layout.integrity_budget_bytes(), 1024 * 1024 * 1024);
    assert_eq!(
        MaintenanceSchedule::default().integrity_interval,
        Duration::from_secs(6 * 60 * 60)
    );
}

// --- REQ-0082: 保存内容と連動した記録の整理 ---

mod prune {
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    pub use axum::http::StatusCode;
    use oci_cache::routing::{RoutingConfig, Upstream};
    pub use oci_cache::server::build_router_shared;
    use oci_cache::server::AppState;
    pub use oci_cache::storage::PruneStage;
    use oci_cache::storage::{AccessIndex, PruneHook};
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    pub fn manifest(tag: &str) -> Vec<u8> {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0}},"layers":[],"annotations":{{"tag":"{tag}"}}}}"#
        )
        .into_bytes()
    }

    /// `repository` を `tags` の内容で配信させる。
    pub async fn serve(server: &MockServer, repository: &str, tags: &[(&str, Vec<u8>)]) {
        for (route, response) in [
            ("/v2/".to_string(), ResponseTemplate::new(200)),
            (
                format!("/v2/{repository}/tags/list"),
                ResponseTemplate::new(200).set_body_string("{}"),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(response)
                .mount(server)
                .await;
        }
        for (tag, content) in tags {
            Mock::given(method("GET"))
                .and(path(format!("/v2/{repository}/manifests/{tag}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(content.clone()))
                .mount(server)
                .await;
        }
    }

    /// `repository` は存在しないと答えさせる。
    pub async fn hide(server: &MockServer, repository: &str) {
        Mock::given(method("GET"))
            .and(path("/v2/"))
            .respond_with(ResponseTemplate::new(200))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/{repository}/tags/list")))
            .respond_with(ResponseTemplate::new(404))
            .mount(server)
            .await;
    }

    pub fn state(
        upstreams: Vec<Upstream>,
        root: &std::path::Path,
        ttl: Option<Duration>,
        hook: Option<PruneHook>,
    ) -> Arc<AppState> {
        let config = RoutingConfig {
            upstreams,
            probe_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let mut state = AppState::new(config, root);
        if let Some(ttl) = ttl {
            state = state.with_tag_manifest_ttl(ttl);
        }
        if let Some(hook) = hook {
            state = state.with_prune_hook(hook);
        }
        Arc::new(state)
    }

    pub async fn get(app: &axum::Router, repo: &str, tag: &str) -> (StatusCode, Vec<u8>) {
        let request = HttpRequest::builder()
            .uri(format!("/v2/{repo}/manifests/{tag}"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, body)
    }

    pub async fn requests_to(server: &MockServer, target: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == target)
            .count()
    }

    /// 永続化されているタグの再検証状態 `(リポジトリ, タグ, ダイジェスト)` と、
    /// ルーティングメモのリポジトリ参照（並べ替え済み）。
    pub fn persisted_of(index: &AccessIndex) -> (Vec<(String, String, String)>, Vec<String>) {
        let mut tags: Vec<_> = index
            .load_tag_states()
            .unwrap()
            .into_iter()
            .map(|s| (s.repository, s.tag, s.digest))
            .collect();
        tags.sort();
        let mut routes: Vec<_> = index
            .load_routing()
            .unwrap()
            .entries
            .into_iter()
            .map(|(repository, _)| repository)
            .collect();
        routes.sort();
        (tags, routes)
    }

    /// 起動中の状態を破棄した後で、`index.redb` を開き直して読む（再起動の表現）。
    pub fn persisted(root: &std::path::Path) -> (Vec<(String, String, String)>, Vec<String>) {
        persisted_of(&AccessIndex::open(root.join("index.redb")).unwrap())
    }

    pub fn hook_at<F, Fut>(stage: PruneStage, action: F) -> PruneHook
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        Arc::new(move |current| {
            if current == stage {
                Box::pin(action())
            } else {
                Box::pin(async {})
            }
        })
    }
}

/// REQ-0082: 保存されていないマニフェストを指すタグの再検証状態は、主記憶と
/// index.redb の両方から消え、再起動後にも復活しない。保存内容が残っているタグは残る。
#[tokio::test]
async fn housekeeping_prunes_tag_state_of_a_manifest_that_is_no_longer_stored() {
    use prune::*;
    let (docker, server) = spawn_upstream("docker.io").await;
    let (latest, other) = (manifest("latest"), manifest("other"));
    serve(
        &server,
        "library/nginx",
        &[("latest", latest.clone()), ("other", other.clone())],
    )
    .await;
    let root = tempdir().unwrap();
    {
        let state = state(vec![docker.clone()], root.path(), None, None);
        let app = build_router_shared(Arc::clone(&state));
        for tag in ["latest", "other"] {
            assert_eq!(get(&app, "library/nginx", tag).await.0, StatusCode::OK);
        }
        state.layout().flush_access().await.unwrap();
        assert_eq!(persisted_of(&state.layout().access_index()).0.len(), 2);

        // 退避・回収・抜き取り検査のいずれでも起きる「実体が無くなった」状態。
        std::fs::remove_file(state.layout().blob_path(&digest_of(&latest)).unwrap()).unwrap();
        let report = state.layout().run_housekeeping_once().await.unwrap();
        assert_eq!(report.pruned_tag_states, 1, "実体の無い状態が整理されない");
        let again = state.layout().run_housekeeping_once().await.unwrap();
        assert_eq!(again.pruned_tag_states, 0, "主記憶に残っていた");
    }
    // 再起動（索引を開き直す）後にも、削除が反映されていて復活しない。
    let expected = vec![(
        "library/nginx".to_string(),
        "other".to_string(),
        digest_of(&other),
    )];
    assert_eq!(persisted(root.path()).0, expected);
    let state = state(vec![docker], root.path(), None, None);
    assert_eq!(persisted_of(&state.layout().access_index()).0, expected);
}

/// REQ-0082: 保存内容が残っていないリポジトリのルーティングメモは消え、次の要求は
/// 順序フォールバックから解決し直す。保存内容が残っているリポジトリのメモとタグの
/// 再検証状態は消えない。
#[tokio::test]
async fn housekeeping_prunes_the_routing_memo_of_a_repository_without_stored_content() {
    use prune::*;
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    for repo in ["acme/gone", "acme/kept"] {
        hide(&docker_server, repo).await;
        serve(
            &ghcr_server,
            repo,
            &[("latest", manifest(repo)), ("v2", manifest("v2"))],
        )
        .await;
    }
    let root = tempdir().unwrap();
    let state = state(vec![docker, ghcr], root.path(), None, None);
    let app = build_router_shared(Arc::clone(&state));
    for repo in ["acme/gone", "acme/kept"] {
        assert_eq!(get(&app, repo, "latest").await.0, StatusCode::OK);
    }
    state.layout().flush_access().await.unwrap();
    let index = state.layout().access_index();
    assert_eq!(persisted_of(&index).1, ["acme/gone", "acme/kept"]);

    state
        .layout()
        .remove_tag("ghcr.io", "acme/gone", "latest")
        .await
        .unwrap();
    let report = state.layout().run_housekeeping_once().await.unwrap();
    assert_eq!(report.pruned_tag_states, 1);
    assert_eq!(report.pruned_routes, 1, "メモが整理されていない");
    let (tags, routes) = persisted_of(&index);
    assert_eq!(routes, ["acme/kept"], "index.redb のメモが整理されていない");
    assert_eq!(
        tags.iter().map(|t| t.0.as_str()).collect::<Vec<_>>(),
        ["acme/kept"],
        "保存内容が残っているタグの状態まで消した、または消えていない"
    );

    // 残した方は、他の上流を探索せずに記録された上流へ向かう。
    let probes = requests_to(&docker_server, "/v2/acme/kept/tags/list").await;
    assert_eq!(get(&app, "acme/kept", "v2").await.0, StatusCode::OK);
    assert_eq!(
        requests_to(&docker_server, "/v2/acme/kept/tags/list").await,
        probes,
        "保存内容が残っているリポジトリのメモを消した"
    );
    // 消した方は、順序フォールバックの先頭（docker.io）から問い合わせ直す。
    let probes = requests_to(&docker_server, "/v2/acme/gone/tags/list").await;
    assert_eq!(get(&app, "acme/gone", "v2").await.0, StatusCode::OK);
    assert!(
        requests_to(&docker_server, "/v2/acme/gone/tags/list").await > probes,
        "メモを消したのに、順序フォールバックから解決し直していない"
    );
}

/// REQ-0082: 判定の後に再取得されて別のダイジェストへ更新された状態は消さない。
#[tokio::test]
async fn pruning_keeps_a_tag_state_refreshed_to_a_new_digest_after_the_judgement() {
    refreshed_after_judgement(true).await;
}

/// REQ-0082: 判定の後に同じダイジェストの実体が再取得されて状態も記録し直された場合も、
/// 実体が戻っているので消さない。
#[tokio::test]
async fn pruning_keeps_a_tag_state_whose_manifest_was_stored_again_after_the_judgement() {
    refreshed_after_judgement(false).await;
}

async fn refreshed_after_judgement(digest_changes: bool) {
    use prune::*;
    use std::sync::OnceLock;
    let (docker, server) = spawn_upstream("docker.io").await;
    let server = Arc::new(server);
    let before = manifest("before");
    serve(&server, "library/nginx", &[("latest", before.clone())]).await;
    let root = tempdir().unwrap();
    let slot: Arc<OnceLock<axum::Router>> = Arc::new(OnceLock::new());
    let hook = {
        let (slot, server) = (Arc::clone(&slot), Arc::clone(&server));
        hook_at(PruneStage::TagStatesJudged, move || {
            let (slot, server) = (Arc::clone(&slot), Arc::clone(&server));
            async move {
                // 判定の後に、同じタグが上流から取り直される。
                if digest_changes {
                    server.reset().await;
                    serve(&server, "library/nginx", &[("latest", manifest("after"))]).await;
                }
                let app = slot.get().unwrap();
                assert_eq!(get(app, "library/nginx", "latest").await.0, StatusCode::OK);
            }
        })
    };
    // 有効期間 0: 状態があっても毎回上流へ確かめる。
    let state = state(vec![docker], root.path(), Some(Duration::ZERO), Some(hook));
    let app = build_router_shared(Arc::clone(&state));
    slot.set(app.clone()).unwrap();
    assert_eq!(get(&app, "library/nginx", "latest").await.0, StatusCode::OK);
    std::fs::remove_file(state.layout().blob_path(&digest_of(&before)).unwrap()).unwrap();

    let report = state.layout().run_housekeeping_once().await.unwrap();

    assert_eq!(report.pruned_tag_states, 0, "再取得された状態を消した");
    state.layout().flush_access().await.unwrap();
    let expected = if digest_changes {
        digest_of(&manifest("after"))
    } else {
        digest_of(&before)
    };
    assert_eq!(
        persisted_of(&state.layout().access_index()).0,
        vec![("library/nginx".to_string(), "latest".to_string(), expected)]
    );
}

/// REQ-0082: 判定の後に解決し直されて記録された（版が進んだ）メモは消さない。
#[tokio::test]
async fn pruning_keeps_a_routing_memo_recorded_again_after_the_judgement() {
    use prune::*;
    use std::sync::OnceLock;
    let (docker, docker_server) = spawn_upstream("docker.io").await;
    let (ghcr, ghcr_server) = spawn_upstream("ghcr.io").await;
    let (docker_server, ghcr_server) = (Arc::new(docker_server), Arc::new(ghcr_server));
    let repo = "acme/tool";
    hide(&docker_server, repo).await;
    serve(&ghcr_server, repo, &[("latest", manifest("a"))]).await;
    let root = tempdir().unwrap();
    let slot: Arc<OnceLock<axum::Router>> = Arc::new(OnceLock::new());
    let hook = {
        let (slot, docker_server, ghcr_server) = (
            Arc::clone(&slot),
            Arc::clone(&docker_server),
            Arc::clone(&ghcr_server),
        );
        hook_at(PruneStage::RoutesJudged, move || {
            let (slot, docker_server, ghcr_server) = (
                Arc::clone(&slot),
                Arc::clone(&docker_server),
                Arc::clone(&ghcr_server),
            );
            async move {
                // 判定の後に、リポジトリが ghcr.io から消えて docker.io に現れ、
                // メモが破棄（REQ-0056）されたうえで docker.io に記録し直される。
                ghcr_server.reset().await;
                hide(&ghcr_server, repo).await;
                docker_server.reset().await;
                serve(&docker_server, repo, &[("latest", manifest("b"))]).await;
                let app = slot.get().unwrap();
                assert_eq!(get(app, repo, "latest").await.0, StatusCode::OK);
            }
        })
    };
    let state = state(vec![docker, ghcr], root.path(), None, Some(hook));
    let app = build_router_shared(Arc::clone(&state));
    slot.set(app.clone()).unwrap();
    assert_eq!(get(&app, repo, "latest").await.0, StatusCode::OK);
    state
        .layout()
        .remove_tag("ghcr.io", repo, "latest")
        .await
        .unwrap();

    let report = state.layout().run_housekeeping_once().await.unwrap();

    assert_eq!(report.pruned_routes, 0, "記録し直されたメモを消した");
    state.layout().flush_access().await.unwrap();
    let routes = state
        .layout()
        .access_index()
        .load_routing()
        .unwrap()
        .entries;
    assert_eq!(routes, vec![(repo.to_string(), "docker.io".to_string())]);
}

fn sha512_digest_of(content: &[u8]) -> String {
    use sha2::Sha512;
    format!("sha512:{}", hex::encode(Sha512::digest(content)))
}

/// 更新時刻を 2 時間前にした一時ファイルを作る（1 時間を超えた残骸）。
fn write_old_temp_file(path: &std::path::Path) {
    std::fs::write(path, b"partial").unwrap();
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(2 * 60 * 60))
        .unwrap();
}

/// REQ-0074: 取得途中の残骸の掃除は、長い周期（回収などの 6 時間ごと）を待たず、
/// 自身の周期（既定は 1 時間）で行う。長い周期の作業を止めても（3600 秒）、掃除の周期だけが
/// 働けば古い一時ファイルは消え、1 時間以内のものは残る。
#[tokio::test]
async fn temp_file_sweep_runs_on_its_own_hourly_schedule() {
    let root = tempdir().unwrap();
    let layout = Arc::new(Layout::new(root.path(), Some(u64::MAX)).unwrap());
    let schedule = MaintenanceSchedule {
        temp_sweep_interval: Duration::from_millis(50),
        ..only_notifications()
    };
    let task = spawn_maintenance(Arc::clone(&layout), schedule);
    let blobs = root.path().join("blobs/sha256");
    let hex = |seed: &[u8]| hex::encode(Sha256::digest(seed));
    let old_temp = blobs.join(format!("{}.tmp.1.0", hex(b"old")));
    let fresh_temp = blobs.join(format!("{}.tmp.1.1", hex(b"fresh")));
    write_old_temp_file(&old_temp);
    std::fs::write(&fresh_temp, b"fresh partial").unwrap();

    eventually(
        "掃除の周期が古い一時ファイルを削除しない",
        || !old_temp.exists(),
    )
    .await;
    assert!(
        fresh_temp.exists(),
        "取得中かもしれない一時ファイルを消した"
    );
    task.abort();
}

/// REQ-0074: 一時ファイルの掃除（起動時・周期）は sha512 の保存先も対象にする。
/// 完成した blob には触れず、1 時間以内のものは残す。
#[tokio::test]
async fn sha512_temp_files_are_removed_at_startup_and_by_the_sweep() {
    let root = tempdir().unwrap();
    let dir = root.path().join("blobs/sha512");
    std::fs::create_dir_all(&dir).unwrap();
    let hex512 = |seed: &[u8]| hex::encode(sha2::Sha512::digest(seed));
    let kept_content = b"completed sha512 blob".to_vec();
    let kept = dir.join(hex512(&kept_content));
    std::fs::write(&kept, &kept_content).unwrap();
    let leftover = dir.join(format!("{}.tmp.7.3", hex512(b"interrupted")));
    std::fs::write(&leftover, b"interrupted download").unwrap();

    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    assert!(!leftover.exists(), "起動時に sha512 の残骸が残っている");
    assert!(kept.exists(), "完成した sha512 の blob を消してはならない");

    let old_temp = dir.join(format!("{}.tmp.1.0", hex512(b"old")));
    let fresh_temp = dir.join(format!("{}.tmp.1.1", hex512(b"fresh")));
    write_old_temp_file(&old_temp);
    std::fs::write(&fresh_temp, b"fresh partial").unwrap();

    let removed = layout.sweep_temp_files_once().await.unwrap();

    assert_eq!(removed, 1);
    assert!(!old_temp.exists(), "古い sha512 の一時ファイルが残っている");
    assert!(
        fresh_temp.exists(),
        "取得中かもしれない一時ファイルを消した"
    );
    assert!(kept.exists());
}

/// REQ-0074: 索引の再構成は sha512 の実体も数える。数えないと、容量の合計にも退避にも
/// 入らず、保存領域の上限を超えて使い続ける。
#[tokio::test]
async fn maintenance_reconciles_sha512_blobs_with_the_index() {
    let root = tempdir().unwrap();
    let content = vec![9u8; 300];
    let digest = sha512_digest_of(&content);
    let dir = root.path().join("blobs/sha512");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(digest.strip_prefix("sha512:").unwrap()), &content).unwrap();

    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    assert_eq!(layout.stored_bytes(), 0, "再構成の前は索引が空");
    layout.run_maintenance_once().await.unwrap();

    assert_eq!(
        layout.stored_bytes(),
        300,
        "実体だけにあった sha512 の blob が再構成で数えられる"
    );
}

/// REQ-0025: 参照されない blob の回収は sha512 の実体も対象にする。
#[tokio::test]
async fn gc_collects_unreferenced_sha512_blobs() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let content = b"orphan sha512 blob".to_vec();
    let digest = sha512_digest_of(&content);
    layout.store_blob(&digest, &content).await.unwrap();

    let removed = layout.collect_garbage().await.unwrap();

    assert_eq!(removed, vec![digest.clone()]);
    assert!(!layout.blob_path(&digest).unwrap().exists());
}

/// REQ-0074: 保存領域の使用量（管理画面の表示）は sha512 の実体も数える。
#[tokio::test]
async fn blob_disk_usage_counts_sha512_blobs() {
    let root = tempdir().unwrap();
    let layout = Layout::new(root.path(), Some(u64::MAX)).unwrap();
    let a = vec![1u8; 10];
    let b = vec![2u8; 25];
    layout.store_blob(&digest_of(&a), &a).await.unwrap();
    layout.store_blob(&sha512_digest_of(&b), &b).await.unwrap();

    layout.run_maintenance_once().await.unwrap();
    let usage = layout.stored_bytes();

    assert_eq!(usage, 35, "sha256 の 10 バイトと sha512 の 25 バイト");
}

/// REQ-0092: 空き容量の下限は保存領域の上限の 5%、ただし最低 1 GiB。
#[test]
fn free_space_floor_is_five_percent_of_capacity_with_a_one_gib_minimum() {
    use oci_cache::storage::free_space_floor;
    const GIB: u64 = 1024 * 1024 * 1024;
    assert_eq!(free_space_floor(0), GIB);
    assert_eq!(free_space_floor(20 * GIB), GIB, "5% がちょうど 1 GiB");
    assert_eq!(
        free_space_floor(19 * GIB),
        GIB,
        "5% が 1 GiB 未満なら最低値"
    );
    assert_eq!(free_space_floor(100 * GIB), 5 * GIB);
    assert_eq!(free_space_floor(1000 * GIB), 50 * GIB);
    assert_eq!(free_space_floor(u64::MAX), u64::MAX / 20);
}

/// REQ-0062 / REQ-0106 / REQ-0107: redb の依存を更新しても、以前の版が書いた
/// `index.redb` / `denylist.redb` を同じ内容で開けること。
///
/// 他のテストは書くのも読むのも同じ版の redb なので、ファイル形式の非互換は
/// 検出できない。非互換のまま出すと、既存の運用では起動できなくなり、拒否
/// リストを引き継げない。`tests/fixtures/redb-4.6/` は redb 4.6.0 を使う版
/// （9456a67）の `AccessIndex` / `DenyIndex` で書いて `compact` したもの。
/// 更新の後の版で作り直すと、このテストの意味が無くなる。
#[test]
fn files_written_by_redb_4_6_are_read_and_stay_writable() {
    use oci_cache::storage::{AccessIndex, DenyIndex, DenyKind, StoredTagState};

    let digest = |n: u32| format!("sha256:{n:064x}");
    let dir = tempdir().unwrap();
    for name in ["index.redb", "denylist.redb"] {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/redb-4.6")
            .join(name);
        std::fs::copy(fixture, dir.path().join(name)).unwrap();
    }

    let check = || {
        let index = AccessIndex::open(dir.path().join("index.redb")).unwrap();
        let records: Vec<(String, u64)> = index
            .snapshot()
            .into_iter()
            .take(2)
            .map(|r| (r.digest, r.size))
            .collect();
        assert_eq!(records, [(digest(1), 111), (digest(2), 222)]);
        assert!(index.is_manifest(&digest(1)) && !index.is_manifest(&digest(2)));
        let routing = index.load_routing().unwrap();
        assert_eq!(routing.fingerprint.as_deref(), Some("fixture-fingerprint"));
        assert_eq!(
            routing.entries,
            [("library/nginx".to_string(), "docker.io".to_string())]
        );
        assert_eq!(
            index.load_tag_states().unwrap(),
            [StoredTagState {
                upstream: "docker.io".to_string(),
                repository: "library/nginx".to_string(),
                tag: "1.27".to_string(),
                digest: digest(1),
                fetched_at_unix_ms: 1_790_000_000_123,
            }]
        );

        let deny = DenyIndex::open(dir.path().join("denylist.redb")).unwrap();
        assert!(deny.is_tag_denied("library/redis", "7"));
        assert!(deny.is_repository_denied("org/blocked"));
        // 3 は手動、4 と 5 はタグ（config・層も含む指定）、6 はリポジトリ由来。
        // 7 は指定の無いリポジトリの層なので、拒否されない
        for n in 3..=6 {
            assert!(deny.is_digest_denied(&digest(n)), "{n}");
        }
        assert!(!deny.is_digest_denied(&digest(7)));
        let entries = deny.list();
        let find = |kind, value: &str| {
            entries
                .iter()
                .find(|e| e.kind == kind && e.value == value)
                .unwrap()
        };
        assert_eq!(
            find(DenyKind::Digest, &digest(3)).reason,
            "手動で登録した理由"
        );
        assert!(find(DenyKind::Tag, "library/redis:7").include_layers);
        assert_eq!(
            find(DenyKind::Digest, &digest(5)).sources,
            ["library/redis:7"]
        );
        assert_eq!(find(DenyKind::Digest, &digest(6)).sources, ["org/blocked"]);
        (index, deny)
    };

    {
        let (index, deny) = check();
        index.touch(&digest(8), 888);
        index.flush().unwrap();
        index.compact().unwrap();
        deny.add(DenyKind::Digest, &digest(9), "").unwrap();
    }
    let (index, deny) = check();
    assert!(index.contains(&digest(8)));
    assert!(deny.is_digest_denied(&digest(9)));
}

// --- REQ-0094: 長く参照されないタグの記録の削除 ---

mod expire {
    use super::prune::{get, manifest, serve, state, StatusCode};
    use super::{digest_of, register_blob, spawn_upstream};
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use oci_cache::config::Config;
    use oci_cache::routing::{RoutingConfig, Upstream};
    use oci_cache::server::{build_admin_router, build_router_shared, AppState, RepairSchedule};
    use oci_cache::storage::PruneStage;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::tempdir;
    use tower::ServiceExt;
    use wiremock::MockServer;

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    const DAY_MS: i64 = 24 * 60 * 60 * 1000;
    const TOKEN: &str = "correct-horse-battery-staple";
    const REPO: &str = "library/nginx";

    fn days(count: u32) -> Duration {
        DAY * count
    }

    /// タグの有効期間は 0 にして、要求のたびに上流へ再検証させる。
    fn start(upstream: &Upstream, root: &Path) -> (Arc<AppState>, axum::Router) {
        let state = state(vec![upstream.clone()], root, Some(Duration::ZERO), None);
        let app = build_router_shared(state.clone());
        (state, app)
    }

    fn routing(upstream: &Upstream) -> RoutingConfig {
        RoutingConfig {
            upstreams: vec![upstream.clone()],
            probe_timeout: Duration::from_secs(2),
            ..Default::default()
        }
    }

    fn image(name: &str, layer: &[u8]) -> Vec<u8> {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":0}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{}","size":{}}}],"annotations":{{"name":"{name}"}}}}"#,
            digest_of(layer),
            layer.len()
        )
        .into_bytes()
    }

    /// 2 つの子を持つ Image Index のタグ `multi`。
    struct Multi {
        index: Vec<u8>,
        children: Vec<Vec<u8>>,
        layers: Vec<Vec<u8>>,
    }

    impl Multi {
        async fn serve(server: &MockServer) -> Self {
            let layers = vec![b"layer-one".to_vec(), b"layer-two".to_vec()];
            let children = vec![image("one", &layers[0]), image("two", &layers[1])];
            let entries: Vec<String> = children
                .iter()
                .map(|child| {
                    format!(
                        r#"{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{}","size":{}}}"#,
                        digest_of(child),
                        child.len()
                    )
                })
                .collect();
            let index = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{}]}}"#,
                entries.join(",")
            )
            .into_bytes();
            let mut routes = vec![
                ("multi".to_string(), index.clone()),
                (digest_of(&index), index.clone()),
            ];
            routes.extend(children.iter().map(|c| (digest_of(c), c.clone())));
            let routes: Vec<(&str, Vec<u8>)> = routes
                .iter()
                .map(|(reference, content)| (reference.as_str(), content.clone()))
                .collect();
            serve(server, REPO, &routes).await;
            for layer in &layers {
                register_blob(server, REPO, &digest_of(layer), layer).await;
            }
            Self {
                index,
                children,
                layers,
            }
        }

        async fn pull(&self, app: &axum::Router) {
            assert_eq!(get(app, REPO, "multi").await.0, StatusCode::OK);
            for child in &self.children {
                assert_eq!(get(app, REPO, &digest_of(child)).await.0, StatusCode::OK);
            }
            for layer in &self.layers {
                assert_eq!(get_blob(app, REPO, layer).await, StatusCode::OK);
            }
        }

        /// タグ指定とダイジェスト指定のどちらでも返さない。
        async fn assert_denied(&self, app: &axum::Router, context: &str) {
            assert_eq!(
                get(app, REPO, "multi").await.0,
                StatusCode::FORBIDDEN,
                "{context}"
            );
            for repository in [REPO, "library/other"] {
                for child in &self.children {
                    assert_eq!(
                        get(app, repository, &digest_of(child)).await.0,
                        StatusCode::FORBIDDEN,
                        "{context} {repository}"
                    );
                }
                for layer in &self.layers {
                    assert_eq!(
                        get_blob(app, repository, layer).await,
                        StatusCode::FORBIDDEN,
                        "{context} {repository}"
                    );
                }
            }
        }
    }

    async fn get_blob(app: &axum::Router, repository: &str, content: &[u8]) -> StatusCode {
        let uri = format!("/v2/{repository}/blobs/{}", digest_of(content));
        request(app, "GET", &uri).await.0
    }

    /// config と層も止める拒否を登録する。
    async fn deny(admin: &axum::Router, kind: &str, value: &str) -> StatusCode {
        let entry = serde_json::json!(
            {"kind": kind, "value": value, "reason": "テスト", "include_layers": true}
        );
        post(admin, "/admin/api/denylist", entry).await
    }

    /// 起動の時の手順を踏んで組み立て直す。
    async fn restart(upstream: &Upstream, root: &Path) -> (Arc<AppState>, axum::Router) {
        let (state, app) = start(upstream, root);
        state.repair_storage().await;
        state.backfill_manifest_records().await.unwrap();
        state.derive_denials().await.unwrap();
        (state, app)
    }

    /// 退避された状態にする（実体を消す）。
    fn remove_stored(root: &Path, content: &[u8]) {
        let digest = digest_of(content);
        let hex = digest.trim_start_matches("sha256:");
        std::fs::remove_file(root.join("blobs/sha256").join(hex)).unwrap();
    }

    fn expired_record(root: &Path) -> std::path::PathBuf {
        root.join("upstreams/docker.io/expired.json")
    }

    /// 上限を最小にした状態。
    fn evicting_state(upstream: &Upstream, root: &Path) -> Arc<AppState> {
        Arc::new(AppState::new(routing(upstream), root).with_storage_capacity(1))
    }

    /// 保護されていない内容を全て退避する（最も新しく参照した 1 件は残るので、別の
    /// 内容を最後に保存する）。
    async fn evict_all_unprotected(state: &AppState) {
        let filler = b"newest".to_vec();
        state
            .layout()
            .store_blob(&digest_of(&filler), &filler)
            .await
            .unwrap();
        state.layout().evict_once().await.unwrap();
    }

    async fn upstream_with(tags: &[&str]) -> (Upstream, MockServer) {
        let (upstream, server) = spawn_upstream("docker.io").await;
        let contents: Vec<(&str, Vec<u8>)> = tags.iter().map(|tag| (*tag, manifest(tag))).collect();
        serve(&server, REPO, &contents).await;
        (upstream, server)
    }

    /// 上流を一時的な不調（429）にする。保存済みの内容は stale で返せる（REQ-0110）。
    async fn take_down(server: &MockServer) {
        server.reset().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(429))
            .mount(server)
            .await;
    }

    async fn expire(state: &AppState) -> usize {
        state
            .layout()
            .run_housekeeping_once()
            .await
            .unwrap()
            .expired_tags
    }

    async fn request(app: &axum::Router, method: &str, uri: &str) -> (StatusCode, Vec<u8>) {
        let request = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, body)
    }

    async fn post(app: &axum::Router, uri: &str, body: serde_json::Value) -> StatusCode {
        let request = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    }

    /// `/api/catalog` に載っているタグ（並べ替え済み）。
    async fn catalog_tags(app: &axum::Router) -> Vec<String> {
        let (_, body) = request(app, "GET", "/api/catalog").await;
        let entries: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
        let mut tags: Vec<String> = entries
            .iter()
            .map(|e| e["tag"].as_str().unwrap().to_string())
            .collect();
        tags.sort();
        tags
    }

    fn stored(state: &AppState, content: &[u8]) -> bool {
        state
            .layout()
            .blob_path(&digest_of(content))
            .unwrap()
            .exists()
    }

    /// 期限を過ぎたタグは一覧から消え、内容はすぐには削除しない。退避の対象になるのは
    /// そのタグの内容だけで、期限内のタグが指す内容は、参照が古くても残る。
    #[tokio::test]
    async fn an_expired_tag_leaves_the_index_and_its_content_becomes_evictable() {
        let (upstream, server) = upstream_with(&["live", "old"]).await;
        let root = tempdir().unwrap();
        {
            let (state, app) = start(&upstream, root.path());
            // 参照の順は live が古く、old が新しい。
            assert_eq!(get(&app, REPO, "live").await.0, StatusCode::OK);
            assert_eq!(get(&app, REPO, "old").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            // 保存内容の参照の順は変えずに、live のタグだけを参照し直す。
            state
                .layout()
                .put_tag("docker.io", REPO, "live", &digest_of(&manifest("live")))
                .await
                .unwrap();

            assert_eq!(expire(&state).await, 1);
            assert_eq!(catalog_tags(&app).await, ["live"]);
            assert!(
                stored(&state, &manifest("old")),
                "期限切れだけで内容を消した"
            );
            take_down(&server).await;
            assert_eq!(get(&app, REPO, "old").await.0, StatusCode::OK, "stale");
            state.layout().age_tags_for_test(days(31));
            state
                .layout()
                .put_tag("docker.io", REPO, "live", &digest_of(&manifest("live")))
                .await
                .unwrap();
            assert_eq!(expire(&state).await, 1);
            state.flush_pending().await.unwrap();
        }
        let state = evicting_state(&upstream, root.path());
        let app = build_router_shared(state.clone());
        evict_all_unprotected(&state).await;
        assert!(
            stored(&state, &manifest("live")),
            "期限内のタグの内容を退避した"
        );
        assert!(
            !stored(&state, &manifest("old")),
            "期限切れの内容が退避されない"
        );
        assert_eq!(get(&app, REPO, "live").await.0, StatusCode::OK);
        assert_ne!(get(&app, REPO, "old").await.0, StatusCode::OK);
    }

    /// 退避の後の定期メンテナンスは、期限切れのタグの再検証状態、ルーティングメモ、
    /// 辿っていた内容の記録を削除する。
    #[tokio::test]
    async fn records_of_an_expired_tag_are_removed_after_its_content_is_evicted() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        {
            let (state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);
            state.flush_pending().await.unwrap();
        }
        assert!(expired_record(root.path()).exists());
        {
            let state = evicting_state(&upstream, root.path());
            evict_all_unprotected(&state).await;
            assert!(!stored(&state, &manifest("a")));
            expire(&state).await;
            state.flush_pending().await.unwrap();
        }
        // ファイルは残し、項目を空にする（無いことは破損と区別できなくなる）。
        assert_eq!(
            std::fs::read(expired_record(root.path())).unwrap(),
            br#"{"tags":[]}"#,
            "記録が残り続ける"
        );
        assert_eq!(super::prune::persisted(root.path()), (vec![], vec![]));
    }

    /// 期限切れのタグと期限内のタグが共有する層は、タグから辿れない内容を回収しても
    /// 残る。期限切れのタグだけの内容は回収の対象になる。
    #[tokio::test]
    async fn a_layer_shared_with_a_live_tag_is_kept_when_unreferenced_content_is_collected() {
        let (upstream, server) = spawn_upstream("docker.io").await;
        let shared = b"shared-layer".to_vec();
        let (live, old) = (image("live", &shared), image("old", &shared));
        serve(
            &server,
            REPO,
            &[("live", live.clone()), ("old", old.clone())],
        )
        .await;
        register_blob(&server, REPO, &digest_of(&shared), &shared).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        assert_eq!(get(&app, REPO, "old").await.0, StatusCode::OK);
        assert_eq!(get_blob(&app, REPO, &shared).await, StatusCode::OK);
        state.layout().age_tags_for_test(days(31));
        assert_eq!(get(&app, REPO, "live").await.0, StatusCode::OK);
        assert_eq!(expire(&state).await, 1);
        assert!(stored(&state, &old), "期限切れだけで内容を消した");

        state.layout().collect_garbage().await.unwrap();
        assert!(!stored(&state, &old));
        assert!(stored(&state, &live));
        assert!(stored(&state, &shared), "期限内のタグの層を回収した");
    }

    /// 期限を過ぎて外れたタグは、次の要求で上流から取得して記録し直す。
    #[tokio::test]
    async fn an_expired_tag_works_again_on_the_next_request() {
        let (upstream, server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        state.layout().age_tags_for_test(days(31));
        assert_eq!(expire(&state).await, 1);

        let before = super::prune::requests_to(&server, &format!("/v2/{REPO}/manifests/a")).await;
        let (status, body) = get(&app, REPO, "a").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, manifest("a"));
        assert!(
            super::prune::requests_to(&server, &format!("/v2/{REPO}/manifests/a")).await > before,
            "上流に確かめていない"
        );
        assert_eq!(catalog_tags(&app).await, ["a"]);
    }

    /// GET だけでなく HEAD、上流に届かない時の stale 応答も参照に数える。期限内の
    /// タグは残り、期限を過ぎた分だけが外れる。
    #[tokio::test]
    async fn head_and_stale_requests_count_as_references() {
        let (upstream, server) = upstream_with(&["get", "head", "stale", "idle"]).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        for tag in ["get", "head", "stale", "idle"] {
            assert_eq!(get(&app, REPO, tag).await.0, StatusCode::OK);
        }
        state.layout().age_tags_for_test(days(29));
        assert_eq!(expire(&state).await, 0, "期限内のタグを外した");

        assert_eq!(get(&app, REPO, "get").await.0, StatusCode::OK);
        let head = format!("/v2/{REPO}/manifests/head");
        assert_eq!(request(&app, "HEAD", &head).await.0, StatusCode::OK);
        take_down(&server).await;
        assert_eq!(get(&app, REPO, "stale").await.0, StatusCode::OK);
        state.layout().age_tags_for_test(days(2));

        assert_eq!(expire(&state).await, 1);
        assert_eq!(catalog_tags(&app).await, ["get", "head", "stale"]);
    }

    /// 参照の時刻は再起動後も引き継ぐ。
    #[tokio::test]
    async fn tag_reference_times_survive_a_restart() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        {
            let (state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(29));
            state.layout().flush_access().await.unwrap();
        }
        let (state, app) = start(&upstream, root.path());
        assert_eq!(expire(&state).await, 0);
        state.layout().age_tags_for_test(days(2));
        assert_eq!(expire(&state).await, 1);
        assert_eq!(catalog_tags(&app).await, Vec::<String>::new());
    }

    /// 参照の時刻が無いタグ（以前の版の保存内容や作り直した索引）は、すぐには外さず、
    /// 無いと分かった時から数える。
    #[tokio::test]
    async fn a_tag_without_a_reference_time_is_counted_from_when_it_is_found() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        {
            let (_state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        }
        std::fs::remove_file(root.path().join("index.redb")).unwrap();
        let (state, app) = start(&upstream, root.path());
        state.backfill_manifest_records().await.unwrap();
        state.layout().age_tags_for_test(days(400));
        assert_eq!(expire(&state).await, 0, "記録の無いタグをすぐに外した");
        state.layout().age_tags_for_test(days(29));
        assert_eq!(expire(&state).await, 0);
        state.layout().age_tags_for_test(days(2));
        assert_eq!(expire(&state).await, 1);
        assert_eq!(catalog_tags(&app).await, Vec::<String>::new());
    }

    /// 稼働中に時計が大きく進んでも戻っても、経過時間は変わらない。
    #[tokio::test]
    async fn a_clock_jump_does_not_change_the_age_of_tags() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        state.layout().age_tags_for_test(days(29));

        state.layout().shift_clock_for_test(400 * DAY_MS);
        assert_eq!(expire(&state).await, 0, "時計が進んで外した");
        state.layout().shift_clock_for_test(-800 * DAY_MS);
        assert_eq!(expire(&state).await, 0);
        assert_eq!(catalog_tags(&app).await, ["a"]);

        state.layout().age_tags_for_test(days(2));
        assert_eq!(expire(&state).await, 1, "経過時間が失われた");
    }

    /// 保存された参照の時刻が現在より後（停止中に時計が戻った）の時は、そこから
    /// 数え直す。
    #[tokio::test]
    async fn a_reference_time_in_the_future_is_counted_again_from_now() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        {
            let (state, app) = start(&upstream, root.path());
            state.layout().shift_clock_for_test(100 * DAY_MS);
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            // 動いていた時刻を残さずに書き出す（残っていれば、起動時に打ち消す）。
            state.layout().access_index().flush().unwrap();
        }
        let (state, _app) = start(&upstream, root.path());
        assert_eq!(expire(&state).await, 0);
        state.layout().age_tags_for_test(days(31));
        assert_eq!(expire(&state).await, 1, "未来の時刻のまま残った");
    }

    /// 期限切れと判定してから削除するまでの間に参照されたタグは、記録に残る。
    #[tokio::test]
    async fn a_tag_referenced_while_it_is_being_removed_stays_recorded() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let app_slot: Arc<std::sync::OnceLock<axum::Router>> = Default::default();
        let pending: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<StatusCode>>>> =
            Default::default();
        let (slot, task) = (app_slot.clone(), pending.clone());
        let hook = super::prune::hook_at(PruneStage::ExpiredTagsJudged, move || {
            let app = slot.get().unwrap().clone();
            let task = task.clone();
            async move {
                let request = tokio::spawn(async move { get(&app, REPO, "a").await.0 });
                *task.lock().unwrap() = Some(request);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        let state = state(vec![upstream], root.path(), None, Some(hook));
        let app = build_router_shared(state.clone());
        app_slot.set(app.clone()).unwrap();
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        state.layout().age_tags_for_test(days(31));

        assert_eq!(expire(&state).await, 1);
        let request = pending.lock().unwrap().take().expect("節目を通っていない");
        assert_eq!(request.await.unwrap(), StatusCode::OK);
        assert_eq!(catalog_tags(&app).await, ["a"]);
    }

    /// 拒否したリポジトリ参照とタグの記録は外さない。解除の後は、そこから数える。
    #[tokio::test]
    async fn records_of_denied_tags_and_repositories_are_not_removed() {
        for (kind, value) in [("tag", "library/nginx:a"), ("repository", REPO)] {
            let (upstream, _server) = upstream_with(&["a"]).await;
            let root = tempdir().unwrap();
            let (state, app) = start(&upstream, root.path());
            let admin = build_admin_router(state.clone(), TOKEN);
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            let entry = serde_json::json!({"kind": kind, "value": value, "reason": "テスト"});
            assert_eq!(
                post(&admin, "/admin/api/denylist", entry).await,
                StatusCode::OK
            );
            state.layout().age_tags_for_test(days(400));
            assert_eq!(expire(&state).await, 0, "{kind}");
            assert_eq!(catalog_tags(&app).await, ["a"], "{kind}");
            let by_digest = digest_of(&manifest("a"));
            assert_eq!(
                get(&app, "library/other", &by_digest).await.0,
                StatusCode::FORBIDDEN,
                "{kind}"
            );

            let uri = format!("/admin/api/denylist?kind={kind}&value={value}");
            assert_eq!(
                request(&admin, "DELETE", &uri).await.0,
                StatusCode::NO_CONTENT
            );
            assert_eq!(expire(&state).await, 0, "解除の直後に外した（{kind}）");
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1, "{kind}");
        }
    }

    /// 同じ内容を指す別のリポジトリのタグが期限切れになっても、拒否は続く。再起動と
    /// 索引の作り直しの後も同じ。
    #[tokio::test]
    async fn expiry_does_not_lift_a_denial_across_restart_and_rebuild() {
        let (upstream, server) = upstream_with(&["a"]).await;
        serve(&server, "library/other", &[("a", manifest("a"))]).await;
        let root = tempdir().unwrap();
        let by_digest = digest_of(&manifest("a"));
        {
            let (state, app) = start(&upstream, root.path());
            let admin = build_admin_router(state.clone(), TOKEN);
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            assert_eq!(get(&app, "library/other", "a").await.0, StatusCode::OK);
            let entry =
                serde_json::json!({"kind": "repository", "value": REPO, "reason": "テスト"});
            assert_eq!(
                post(&admin, "/admin/api/denylist", entry).await,
                StatusCode::OK
            );
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);
            state.layout().flush_access().await.unwrap();
        }
        for rebuild in [false, true] {
            if rebuild {
                std::fs::remove_file(root.path().join("index.redb")).unwrap();
            }
            let (state, app) = start(&upstream, root.path());
            state.repair_storage().await;
            state.backfill_manifest_records().await.unwrap();
            state.derive_denials().await.unwrap();
            for repository in [REPO, "library/other", "library/third"] {
                assert_eq!(
                    get(&app, repository, &by_digest).await.0,
                    StatusCode::FORBIDDEN,
                    "{repository} rebuild={rebuild}"
                );
            }
            assert_ne!(get(&app, "library/other", "a").await.0, StatusCode::OK);
        }
    }

    /// 期限切れで索引から外した後に登録した拒否も、内容が保存されている間は、その
    /// タグから辿って止める。
    #[tokio::test]
    async fn a_denial_registered_after_expiry_still_covers_the_stored_content() {
        for (kind, value) in [("tag", "library/nginx:a"), ("repository", REPO)] {
            let (upstream, _server) = upstream_with(&["a"]).await;
            let root = tempdir().unwrap();
            let (state, app) = start(&upstream, root.path());
            let admin = build_admin_router(state.clone(), TOKEN);
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);

            let entry = serde_json::json!({"kind": kind, "value": value, "reason": "テスト"});
            assert_eq!(
                post(&admin, "/admin/api/denylist", entry).await,
                StatusCode::OK,
                "{kind}"
            );
            let by_digest = digest_of(&manifest("a"));
            assert_eq!(
                get(&app, "library/other", &by_digest).await.0,
                StatusCode::FORBIDDEN,
                "{kind}"
            );
        }
    }

    /// 取り直しを待つ内容がある間は、回収と同じく外さない。
    #[tokio::test]
    async fn tags_are_not_removed_while_content_is_waiting_for_repair() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        state.layout().age_tags_for_test(days(31));
        let marker = root
            .path()
            .join("blobs/sha256")
            .join(format!("{}.damaged", "1".repeat(64)));
        std::fs::write(&marker, b"x").unwrap();
        assert_eq!(expire(&state).await, 0);
        std::fs::remove_file(marker).unwrap();
        assert_eq!(expire(&state).await, 1);
    }

    /// 読めないタグ索引は変えず、その上流の参照の時刻も保つ。読める索引の期限切れは
    /// 外す。
    #[tokio::test]
    async fn an_unreadable_tag_index_is_left_alone() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        let digest = digest_of(&manifest("a"));
        state
            .layout()
            .put_tag("ghcr.io", REPO, "kept", &digest)
            .await
            .unwrap();
        let path = root.path().join("upstreams/ghcr.io/index.json");
        let healthy = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"{broken").unwrap();
        state.layout().age_tags_for_test(days(31));

        assert_eq!(expire(&state).await, 1);
        assert_eq!(std::fs::read(&path).unwrap(), b"{broken");

        std::fs::write(&path, healthy).unwrap();
        assert_eq!(expire(&state).await, 1, "参照の時刻を失った");
    }

    /// 停止していた時間は、経過に数えない。
    #[tokio::test]
    async fn downtime_does_not_count_towards_the_retention() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        {
            let (state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(29));
            // このプロセスが 400 日前に止まったことにする。
            state.layout().shift_clock_for_test(-400 * DAY_MS);
            state.layout().flush_access().await.unwrap();
        }
        let (state, app) = start(&upstream, root.path());
        assert_eq!(expire(&state).await, 0, "停止していた時間を数えた");
        assert_eq!(catalog_tags(&app).await, ["a"]);
        state.layout().age_tags_for_test(days(2));
        assert_eq!(expire(&state).await, 1);
    }

    /// 期限切れの後に登録する拒否は、再検証状態を失っても、Image Index が退避されても、
    /// 保存されている内容に及ぶ。タグの拒否もリポジトリの拒否も同じ。
    #[tokio::test]
    async fn a_later_denial_covers_an_expired_image_index_without_its_revalidation_state() {
        for condition in ["upstream_changed", "index_rebuilt", "image_index_evicted"] {
            for kind in ["tag", "repository"] {
                let context = format!("{condition} {kind}");
                let (upstream, server) = spawn_upstream("docker.io").await;
                let multi = Multi::serve(&server).await;
                let root = tempdir().unwrap();
                {
                    let (state, app) = start(&upstream, root.path());
                    multi.pull(&app).await;
                    state.layout().age_tags_for_test(days(31));
                    assert_eq!(expire(&state).await, 1, "{context}");
                    state.flush_pending().await.unwrap();
                }
                let (mut upstream, mut server) = (upstream, server);
                match condition {
                    "upstream_changed" => {
                        (upstream, server) = spawn_upstream("docker.io").await;
                        Multi::serve(&server).await;
                    }
                    "index_rebuilt" => {
                        std::fs::remove_file(root.path().join("index.redb")).unwrap()
                    }
                    _ => remove_stored(root.path(), &multi.index),
                }
                let value = match kind {
                    "tag" => format!("{REPO}:multi"),
                    _ => REPO.to_string(),
                };
                {
                    let (state, app) = restart(&upstream, root.path()).await;
                    let admin = build_admin_router(state.clone(), TOKEN);
                    assert_eq!(
                        deny(&admin, kind, &value).await,
                        StatusCode::OK,
                        "{context}"
                    );
                    multi.assert_denied(&app, &context).await;
                    state.flush_pending().await.unwrap();
                }
                let (_state, app) = restart(&upstream, root.path()).await;
                multi.assert_denied(&app, &context).await;
                drop(server);
            }
        }
    }

    /// マニフェストが退避されて層だけが残り、上流から取り直せなくても、後から登録する
    /// 拒否は残っている層に及ぶ。
    #[tokio::test]
    async fn a_later_denial_covers_layers_whose_manifests_were_evicted() {
        for kind in ["tag", "repository"] {
            let (upstream, server) = spawn_upstream("docker.io").await;
            let multi = Multi::serve(&server).await;
            let root = tempdir().unwrap();
            {
                let (state, app) = start(&upstream, root.path());
                multi.pull(&app).await;
                state.layout().age_tags_for_test(days(31));
                assert_eq!(expire(&state).await, 1);
                state.flush_pending().await.unwrap();
            }
            remove_stored(root.path(), &multi.index);
            for child in &multi.children {
                remove_stored(root.path(), child);
            }
            take_down(&server).await;
            let (state, app) = restart(&upstream, root.path()).await;
            let admin = build_admin_router(state.clone(), TOKEN);
            let value = match kind {
                "tag" => format!("{REPO}:multi"),
                _ => REPO.to_string(),
            };
            deny(&admin, kind, &value).await;
            for layer in &multi.layers {
                assert_eq!(
                    get_blob(&app, "library/other", layer).await,
                    StatusCode::FORBIDDEN,
                    "{kind}"
                );
            }
        }
    }

    /// 期限切れのタグが別の内容を指すようになっても、以前の内容が保存されている間は、
    /// タグの拒否が以前の内容にも及ぶ。
    #[tokio::test]
    async fn a_tag_denial_covers_content_the_tag_held_before_it_expired() {
        let (upstream, server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        state.layout().age_tags_for_test(days(31));
        assert_eq!(expire(&state).await, 1);
        server.reset().await;
        serve(&server, REPO, &[("a", manifest("new"))]).await;
        assert_eq!(get(&app, REPO, "a").await.1, manifest("new"));
        expire(&state).await;

        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(
            deny(&admin, "tag", &format!("{REPO}:a")).await,
            StatusCode::OK
        );
        for content in [manifest("a"), manifest("new")] {
            assert_eq!(
                get(&app, "library/other", &digest_of(&content)).await.0,
                StatusCode::FORBIDDEN
            );
        }
    }

    /// 辿る先を確かめられないタグは外さない。
    #[tokio::test]
    async fn a_tag_whose_reach_cannot_be_determined_is_kept() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        state.layout().age_tags_for_test(days(31));
        let path = state
            .layout()
            .blob_path(&digest_of(&manifest("a")))
            .unwrap();
        std::fs::write(&path, b"{").unwrap();
        assert_eq!(expire(&state).await, 0, "解析できないマニフェスト");
        assert_eq!(catalog_tags(&app).await, ["a"]);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(expire(&state).await, 0, "保存していないマニフェスト");
    }

    /// 解析できない期限切れの記録は退避して、再検証状態から作り直す。
    #[tokio::test]
    async fn a_broken_record_of_expired_tags_is_rebuilt() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        {
            let (state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);
            state.flush_pending().await.unwrap();
        }
        std::fs::write(expired_record(root.path()), b"{broken").unwrap();
        let (state, app) = restart(&upstream, root.path()).await;
        assert!(expired_record(root.path())
            .with_extension("json.broken")
            .exists());
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        assert_eq!(
            get(&app, "library/other", &digest_of(&manifest("a")))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }

    /// `a` を期限切れにし、再検証状態を失う。以後、`a` の内容を知るのは期限切れの
    /// 記録とその写しだけになる。
    async fn expire_and_forget_states(upstream: &Upstream, root: &Path) {
        {
            let (state, app) = start(upstream, root);
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);
            state.flush_pending().await.unwrap();
        }
        std::fs::remove_file(root.join("index.redb")).unwrap();
    }

    fn expired_copy(root: &Path) -> std::path::PathBuf {
        expired_record(root).with_extension("json.bak")
    }

    async fn assert_denied_by_digest(app: &axum::Router, content: &[u8]) {
        let status = get(app, "library/other", &digest_of(content)).await.0;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// リポジトリの拒否を登録し、状態と本文を返す。
    async fn deny_repository(admin: &axum::Router) -> (StatusCode, String) {
        let entry = serde_json::json!(
            {"kind": "repository", "value": REPO, "reason": "テスト", "include_layers": true}
        );
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/admin/api/denylist")
            .header("Authorization", format!("Bearer {TOKEN}"))
            .header("Content-Type", "application/json")
            .body(Body::from(entry.to_string()))
            .unwrap();
        let response = admin.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn listed_as_unreadable(admin: &axum::Router) -> bool {
        let (_, body) = request(admin, "GET", "/admin/api/denylist").await;
        let entries: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
        entries.iter().any(|e| e["unreadable_tag_records"] == true)
    }

    /// 期限切れの記録が壊れるか無くなっても、写しから作り直し、後から登録する拒否が
    /// 写しだけが知る内容に及ぶ。
    #[tokio::test]
    async fn a_denial_registered_after_damage_uses_the_copy_of_expired_tags() {
        for damaged in [true, false] {
            let (upstream, _server) = upstream_with(&["a"]).await;
            let root = tempdir().unwrap();
            expire_and_forget_states(&upstream, root.path()).await;
            let record = expired_record(root.path());
            if damaged {
                std::fs::write(&record, b"{broken").unwrap();
            } else {
                std::fs::remove_file(&record).unwrap();
            }

            let (state, app) = restart(&upstream, root.path()).await;
            let admin = build_admin_router(state.clone(), TOKEN);
            assert_eq!(deny_repository(&admin).await.0, StatusCode::OK, "{damaged}");
            assert_denied_by_digest(&app, &manifest("a")).await;
            assert_eq!(
                std::fs::read(&record).unwrap(),
                std::fs::read(expired_copy(root.path())).unwrap()
            );
        }
    }

    /// 元も写しも使えない時は、記録が不完全であることを、運用者が
    /// `expired.json.broken` を消すまで拒否の登録で知らせる。配信と他のタグの
    /// 期限切れは止めない。
    #[tokio::test]
    async fn an_incomplete_record_of_expired_tags_is_reported_until_the_broken_file_is_removed() {
        let (upstream, _server) = upstream_with(&["a", "b"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        let record = expired_record(root.path());
        std::fs::write(&record, b"{broken").unwrap();
        std::fs::write(expired_copy(root.path()), b"{broken").unwrap();
        {
            let (state, app) = restart(&upstream, root.path()).await;
            assert_eq!(get(&app, REPO, "b").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);
            state.flush_pending().await.unwrap();
        }

        // 再起動の後も、後から記録を書き足した後も、知らせ続ける。
        let (state, _app) = restart(&upstream, root.path()).await;
        let admin = build_admin_router(state.clone(), TOKEN);
        let (status, body) = deny_repository(&admin).await;
        assert_ne!(status, StatusCode::OK);
        assert!(body.contains("不完全"), "{body}");
        assert!(listed_as_unreadable(&admin).await);

        std::fs::remove_file(record.with_extension("json.broken")).unwrap();
        state.derive_denials().await.unwrap();
        assert!(!listed_as_unreadable(&admin).await);
        assert_eq!(deny_repository(&admin).await.0, StatusCode::OK);
    }

    /// 最後の項目を整理して空になった記録は、破損とはみなさない。
    #[tokio::test]
    async fn an_emptied_record_of_expired_tags_is_not_treated_as_damaged() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        {
            let (state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);
            remove_stored(root.path(), &manifest("a"));
            expire(&state).await;
            state.flush_pending().await.unwrap();
        }
        let record = expired_record(root.path());
        for path in [record.clone(), expired_copy(root.path())] {
            assert_eq!(std::fs::read(path).unwrap(), br#"{"tags":[]}"#);
        }

        let (state, _app) = restart(&upstream, root.path()).await;
        assert!(!record.with_extension("json.broken").exists());
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(deny_repository(&admin).await.0, StatusCode::OK);
    }

    /// 壊れるか無くなった写しは、起動の時に元から書き直す。
    #[tokio::test]
    async fn a_lost_copy_of_expired_tags_is_written_again() {
        for damaged in [true, false] {
            let (upstream, _server) = upstream_with(&["a"]).await;
            let root = tempdir().unwrap();
            expire_and_forget_states(&upstream, root.path()).await;
            let copy = expired_copy(root.path());
            if damaged {
                std::fs::write(&copy, b"{broken").unwrap();
            } else {
                std::fs::remove_file(&copy).unwrap();
            }

            let (_state, _app) = restart(&upstream, root.path()).await;
            assert_eq!(
                std::fs::read(&copy).unwrap(),
                std::fs::read(expired_record(root.path())).unwrap()
            );
        }
    }

    /// 起動の時に作り直せなかった期限切れの記録は、動いたまま裏でやり直す。写しを
    /// 読み取れない間は、壊れた記録を置き換えない。
    #[tokio::test]
    async fn rebuilding_the_record_of_expired_tags_is_retried_while_running() {
        // 書き込みの失敗（元が壊れた場合と無い場合）と、写しの読み取りの失敗。
        for (missing, unreadable_copy) in [(false, false), (true, false), (false, true)] {
            let (upstream, _server) = upstream_with(&["a"]).await;
            let root = tempdir().unwrap();
            expire_and_forget_states(&upstream, root.path()).await;
            let record = expired_record(root.path());
            if missing {
                std::fs::remove_file(&record).unwrap();
            } else {
                std::fs::write(&record, b"{broken").unwrap();
            }
            let copy = expired_copy(root.path());
            let saved = copy.with_extension("saved");
            let blocker = record.with_extension("json.tmp");
            if unreadable_copy {
                // 自身を指すリンクにして、読み取りだけを失敗させる。
                std::fs::rename(&copy, &saved).unwrap();
                std::os::unix::fs::symlink(&copy, &copy).unwrap();
            } else {
                // 一時ファイルの名前にディレクトリを置き、元の書き込みを失敗させる。
                std::fs::create_dir(&blocker).unwrap();
            }

            let (state, app) = restart(&upstream, root.path()).await;
            let untouched = if missing {
                None
            } else {
                Some(b"{broken".to_vec())
            };
            assert_eq!(std::fs::read(&record).ok(), untouched);
            let admin = build_admin_router(state.clone(), TOKEN);
            assert_ne!(deny(&admin, "repository", REPO).await, StatusCode::OK);

            if unreadable_copy {
                std::fs::rename(&saved, &copy).unwrap();
            } else {
                std::fs::remove_dir(&blocker).unwrap();
            }
            state.run_repair_once().await;
            assert_eq!(
                std::fs::read(&record).unwrap(),
                std::fs::read(&copy).unwrap()
            );
            assert_denied_by_digest(&app, &manifest("a")).await;
        }
    }

    /// タグの拒否の登録で、上流の一覧の 2 回目の取得に失敗しても、キャッシュに
    /// 無いとは扱わない。
    #[tokio::test]
    async fn a_failed_upstream_listing_is_not_taken_as_no_expired_tags() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        // 仕掛けた後の 2 回目の取得だけを失敗させる。
        let calls = Arc::new(AtomicUsize::new(usize::MAX / 2));
        let fault = {
            let calls = calls.clone();
            Arc::new(move |_: &Path| {
                (calls.fetch_add(1, Ordering::SeqCst) == 1)
                    .then(|| std::io::Error::from_raw_os_error(5))
            })
        };
        let state = Arc::new(
            AppState::new(routing(&upstream), root.path()).with_list_fault_for_test(fault),
        );
        let admin = build_admin_router(state.clone(), TOKEN);
        calls.store(0, Ordering::SeqCst);

        let tag = format!("{REPO}:a");
        let status = deny(&admin, "tag", &tag).await;

        // 一覧を読めない分は未完了として知らせ、名前は登録する。
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(state.layout().catalog().await.unwrap().len(), 0);
        let (_, body) = request(&admin, "GET", "/admin/api/denylist").await;
        assert!(String::from_utf8_lossy(&body).contains(&tag));
    }

    /// 再検証状態が指す内容の有無を確かめられない時も、キャッシュに無いとは扱わない。
    #[tokio::test]
    async fn content_that_cannot_be_checked_is_not_taken_as_not_cached() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let (state, app) = start(&upstream, root.path());
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        std::fs::remove_file(root.path().join("upstreams/docker.io/index.json")).unwrap();
        // 自身を指すリンクにして、有無の確認だけを失敗させる。
        let digest = digest_of(&manifest("a"));
        remove_stored(root.path(), &manifest("a"));
        let path = root
            .path()
            .join("blobs/sha256")
            .join(digest.trim_start_matches("sha256:"));
        std::os::unix::fs::symlink(&path, &path).unwrap();

        let admin = build_admin_router(state.clone(), TOKEN);
        let status = deny(&admin, "tag", &format!("{REPO}:a")).await;

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// 稼働中に壊れた記録は、拒否も取り直しの対象も無くても見つけて直す。
    #[tokio::test]
    async fn a_record_damaged_while_running_is_repaired_without_a_request() {
        for name in ["expired.json", "expired.json.bak"] {
            let (upstream, _server) = upstream_with(&["a", "b"]).await;
            let root = tempdir().unwrap();
            expire_and_forget_states(&upstream, root.path()).await;
            let (state, app) = restart(&upstream, root.path()).await;
            assert_eq!(get(&app, REPO, "b").await.0, StatusCode::OK);
            let repair = state.spawn_repair(quick_schedule(), None);
            // 最初の巡回が終わって、合図を待つようにする。
            tokio::time::sleep(Duration::from_millis(200)).await;
            let record = root.path().join("upstreams/docker.io").join(name);
            std::fs::write(&record, b"{broken").unwrap();

            wait_until(|| is_json(&record)).await;
            repair.abort();
        }
    }

    /// 稼働中に壊れたタグ索引は起動し直すまで作り直さず、拒否の登録で知らせ続ける。
    /// 同じ上流か別の上流の期限切れの記録を直しても変わらない。
    #[tokio::test]
    async fn a_tag_index_damaged_while_running_is_left_for_the_next_start() {
        for index_upstream in ["docker.io", "ghcr.io"] {
            let (upstream, _server) = upstream_with(&["a"]).await;
            let root = tempdir().unwrap();
            expire_and_forget_states(&upstream, root.path()).await;
            let (state, _app) = restart(&upstream, root.path()).await;
            let (reports, mut passes) = tokio::sync::mpsc::unbounded_channel();
            let repair = state.spawn_repair(quick_schedule(), Some(reports));
            // 最初の巡回が終わってから壊す。
            passes.recv().await.unwrap();
            let dir = root.path().join("upstreams").join(index_upstream);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("index.json"), b"{broken").unwrap();
            // 直さない異常のために、巡回を起こさない。
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(passes.try_recv().is_err());
            let record = expired_record(root.path());
            std::fs::write(&record, b"{broken").unwrap();

            wait_until(|| is_json(&record)).await;
            let admin = build_admin_router(state.clone(), TOKEN);
            assert_ne!(deny(&admin, "repository", REPO).await, StatusCode::OK);
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(std::fs::read(dir.join("index.json")).unwrap(), b"{broken");
            assert!(listed_as_unreadable(&admin).await);
            repair.abort();
        }
    }

    /// 起動の時に使えなかった索引の再試行は、後で壊れた索引を作り直さない。
    #[tokio::test]
    async fn retrying_a_start_fault_leaves_an_index_damaged_later() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        let upstreams = root.path().join("upstreams");
        std::fs::create_dir_all(upstreams.join("ghcr.io")).unwrap();
        let at_start = upstreams.join("ghcr.io/index.json");
        // 自身を指すリンクにして、読み取りだけを失敗させる。
        std::os::unix::fs::symlink(&at_start, &at_start).unwrap();
        let (state, _app) = restart(&upstream, root.path()).await;

        let later = upstreams.join("docker.io/index.json");
        std::fs::write(&later, b"{broken").unwrap();
        std::fs::remove_file(&at_start).unwrap();
        std::fs::write(&at_start, b"{broken").unwrap();
        state.run_repair_once().await;

        assert!(is_json(&at_start));
        assert_eq!(std::fs::read(&later).unwrap(), b"{broken");
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_ne!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        assert!(listed_as_unreadable(&admin).await);
    }

    /// 再試行の時に上流の一覧を読めなくても、起動の時に使えなかった上流の対象は
    /// 変えない（空にも、全ての上流にもしない）。
    #[tokio::test]
    async fn a_failed_listing_during_a_retry_keeps_the_targets() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        let upstreams = root.path().join("upstreams");
        std::fs::create_dir_all(upstreams.join("ghcr.io")).unwrap();
        let at_start = upstreams.join("ghcr.io/index.json");
        std::os::unix::fs::symlink(&at_start, &at_start).unwrap();
        let (state, failing) = start_with_listing_switch(&upstream, root.path(), false).await;

        std::fs::remove_file(&at_start).unwrap();
        std::fs::write(&at_start, b"{broken").unwrap();
        let later = upstreams.join("docker.io/index.json");
        std::fs::write(&later, b"{broken").unwrap();
        failing.store(true, Ordering::SeqCst);
        state.run_repair_once().await;
        failing.store(false, Ordering::SeqCst);
        state.run_repair_once().await;

        assert!(is_json(&at_start));
        assert_eq!(std::fs::read(&later).unwrap(), b"{broken");
    }

    /// 起動の時に上流の一覧を読めなければ、読めた時に全ての上流を調べる。
    #[tokio::test]
    async fn a_listing_failure_at_start_checks_every_upstream_once_it_works() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        let index = root.path().join("upstreams/docker.io/index.json");
        std::fs::write(&index, b"{broken").unwrap();
        let (state, failing) = start_with_listing_switch(&upstream, root.path(), true).await;
        state.run_repair_once().await;
        assert_eq!(std::fs::read(&index).unwrap(), b"{broken");

        failing.store(false, Ordering::SeqCst);
        state.run_repair_once().await;

        assert!(is_json(&index));
    }

    /// 上流の一覧の取得の失敗を切り替えられる状態で起動する。
    async fn start_with_listing_switch(
        upstream: &Upstream,
        root: &Path,
        fail: bool,
    ) -> (Arc<AppState>, Arc<std::sync::atomic::AtomicBool>) {
        let failing = Arc::new(std::sync::atomic::AtomicBool::new(fail));
        let fault = {
            let failing = failing.clone();
            Arc::new(move |_: &Path| {
                failing
                    .load(Ordering::SeqCst)
                    .then(|| std::io::Error::from_raw_os_error(5))
            })
        };
        let state =
            Arc::new(AppState::new(routing(upstream), root).with_list_fault_for_test(fault));
        state.repair_storage().await;
        (state, failing)
    }

    /// 期限切れの記録と写しが両方なくなっても、記録があった印が残っていれば、空と
    /// せずに不完全として知らせる。`expired.json.broken` を消すと終わる（REQ-0094）。
    #[tokio::test]
    async fn losing_both_record_files_is_reported_until_acknowledged() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        // `index.redb` が無い状態からの起動は、残っている記録から印を付け直す。
        drop(restart(&upstream, root.path()).await);
        let record = expired_record(root.path());
        std::fs::remove_file(&record).unwrap();
        std::fs::remove_file(expired_copy(root.path())).unwrap();

        let (state, _app) = restart(&upstream, root.path()).await;
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_ne!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        assert!(listed_as_unreadable(&admin).await);

        std::fs::remove_file(record.with_extension("json.broken")).unwrap();
        state.run_repair_once().await;
        assert!(!listed_as_unreadable(&admin).await);
        drop((state, admin, _app));
        // 空になった記録には印が残らず、次の起動でも知らせない。
        let (state, _app) = restart(&upstream, root.path()).await;
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        assert!(!listed_as_unreadable(&admin).await);
    }

    /// 稼働中になくなった場合も、作り直す前の登録と、作り直した後の両方で知らせる。
    #[tokio::test]
    async fn record_files_lost_while_running_are_reported() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        let (state, _app) = restart(&upstream, root.path()).await;
        let record = expired_record(root.path());
        std::fs::remove_file(&record).unwrap();
        std::fs::remove_file(expired_copy(root.path())).unwrap();
        let admin = build_admin_router(state.clone(), TOKEN);

        assert_ne!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        state.run_repair_once().await;

        assert!(record.exists() && record.with_extension("json.broken").exists());
        assert!(listed_as_unreadable(&admin).await);
    }

    /// 上流のディレクトリごとなくなった記録も、空とはしない。
    #[tokio::test]
    async fn a_removed_upstream_directory_is_not_taken_as_an_empty_record() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        drop(restart(&upstream, root.path()).await);
        std::fs::remove_dir_all(root.path().join("upstreams/docker.io")).unwrap();

        let (state, _app) = restart(&upstream, root.path()).await;
        let admin = build_admin_router(state.clone(), TOKEN);

        assert_ne!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        assert!(listed_as_unreadable(&admin).await);
    }

    /// 整理の間に始めた保存（整理の中で終わったか、そのタスク）。
    type PendingCommit = (bool, tokio::task::JoinHandle<()>);

    /// 期限切れの記録の整理は、内容が無いことの確認から記録の書き換えまで、保存の
    /// 確定を待たせる（書き換えの前に保存された内容の記録を落とさない。REQ-0094）。
    #[tokio::test]
    async fn content_is_not_committed_while_its_record_is_being_pruned() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let shared: Arc<std::sync::OnceLock<std::sync::Weak<AppState>>> = Default::default();
        let commit: Arc<std::sync::Mutex<Option<PendingCommit>>> = Default::default();
        let (seen, stored) = (shared.clone(), commit.clone());
        let hook = super::prune::hook_at(PruneStage::ExpiredRecordJudged, move || {
            let state = seen.get().and_then(std::sync::Weak::upgrade).unwrap();
            let stored = stored.clone();
            async move {
                let storing = state.clone();
                let task = tokio::spawn(async move {
                    let content = manifest("a");
                    let layout = storing.layout();
                    layout
                        .store_blob(&digest_of(&content), &content)
                        .await
                        .unwrap();
                });
                // 確定が終わるか、待たされていると分かるまで待つ。
                while !task.is_finished() && state.layout().waiting_commits_for_test() == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let finished = task.is_finished();
                *stored.lock().unwrap() = Some((finished, task));
            }
        });
        let state = Arc::new(
            AppState::new(routing(&upstream), root.path())
                .with_tag_manifest_ttl(Duration::ZERO)
                .with_prune_hook(hook),
        );
        shared.set(Arc::downgrade(&state)).unwrap();
        let app = build_router_shared(state.clone());
        assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
        state.layout().age_tags_for_test(days(31));
        assert_eq!(expire(&state).await, 1);
        remove_stored(root.path(), &manifest("a"));
        assert!(commit.lock().unwrap().is_none());

        expire(&state).await;

        let (finished_during_pruning, task) = commit.lock().unwrap().take().unwrap();
        assert!(!finished_during_pruning);
        task.await.unwrap();
    }

    /// 稼働中に壊れた期限切れの記録は写しから作り直し、壊れている間に登録した拒否も
    /// 操作なしで導出し直す。
    #[tokio::test]
    async fn a_denial_registered_during_damage_takes_effect_without_a_restart() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        expire_and_forget_states(&upstream, root.path()).await;
        let (state, app) = restart(&upstream, root.path()).await;
        let record = expired_record(root.path());
        // 作り直しの書き込みを失敗させ、壊れている間に登録する。
        let blocker = record.with_extension("json.tmp");
        std::fs::create_dir(&blocker).unwrap();
        std::fs::write(&record, b"{broken").unwrap();
        let repair = state.spawn_repair(quick_schedule(), None);
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_ne!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        assert!(listed_as_unreadable(&admin).await);

        std::fs::remove_dir(&blocker).unwrap();

        let denied = digest_of(&manifest("a"));
        for _ in 0..200 {
            if get(&app, "library/other", &denied).await.0 == StatusCode::FORBIDDEN
                && !listed_as_unreadable(&admin).await
            {
                repair.abort();
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("拒否が導出し直されない");
    }

    fn quick_schedule() -> RepairSchedule {
        RepairSchedule {
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(200),
        }
    }

    fn is_json(path: &Path) -> bool {
        std::fs::read(path)
            .is_ok_and(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).is_ok())
    }

    async fn wait_until(mut done: impl FnMut() -> bool) {
        for _ in 0..200 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("時間内に直らない");
    }

    /// 保存したばかりのマニフェストは、並行する退避で消さない。
    #[tokio::test]
    async fn a_freshly_fetched_manifest_is_not_evicted_before_it_is_recorded() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let state =
            Arc::new(AppState::new(routing(&upstream), root.path()).with_storage_capacity(100));
        let app = build_router_shared(state.clone());
        let older = vec![7u8; 1000];
        state
            .layout()
            .store_blob(&digest_of(&older), &older)
            .await
            .unwrap();
        let tags = state.layout().lock_tags().await;
        let evicting = {
            let state = state.clone();
            tokio::spawn(async move { state.layout().evict_once().await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let request = tokio::spawn({
            let app = app.clone();
            async move { get(&app, REPO, "a").await.0 }
        });
        while !stored(&state, &manifest("a")) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(tags);
        assert_eq!(evicting.await.unwrap(), [digest_of(&older)]);
        assert_eq!(request.await.unwrap(), StatusCode::OK);
        assert!(stored(&state, &manifest("a")));
    }

    /// 時刻が変わった後の参照は、その後の補正でずらさない。
    #[tokio::test]
    async fn a_reference_made_after_a_clock_change_keeps_its_time() {
        for jump in [-40 * DAY_MS, 40 * DAY_MS] {
            let (upstream, _server) = upstream_with(&["a"]).await;
            let root = tempdir().unwrap();
            let (state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            // 次の定期の書き出しより前に、時刻が変わって参照が来る。
            state.layout().shift_clock_for_test(jump);
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().flush_access().await.unwrap();
            assert_eq!(expire(&state).await, 0, "{jump}");
            assert_eq!(catalog_tags(&app).await, ["a"], "{jump}");
        }
    }

    /// 期限切れの控えは回収の保護に使わない。外した後に直接移ったタグの以前の内容は
    /// 回収せず、記録し直した後で置き換えた内容は通常どおり回収する。
    #[tokio::test]
    async fn collection_after_expiry_follows_the_tags_that_are_recorded() {
        for recorded_again in [false, true] {
            let (upstream, server) = upstream_with(&["a"]).await;
            let root = tempdir().unwrap();
            let (state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);
            if recorded_again {
                assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            }
            server.reset().await;
            serve(&server, REPO, &[("a", manifest("new"))]).await;
            assert_eq!(get(&app, REPO, "a").await.1, manifest("new"));

            state.layout().collect_pending_garbage().await.unwrap();
            assert_eq!(stored(&state, &manifest("a")), !recorded_again);
        }
    }

    /// 期限切れの記録の作り直しを書き終えられなくても、次の起動でやり直す。
    #[tokio::test]
    async fn rebuilding_the_record_of_expired_tags_is_retried_at_the_next_start() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        {
            let (state, app) = start(&upstream, root.path());
            assert_eq!(get(&app, REPO, "a").await.0, StatusCode::OK);
            state.layout().age_tags_for_test(days(31));
            assert_eq!(expire(&state).await, 1);
            state.flush_pending().await.unwrap();
        }
        let record = expired_record(root.path());
        std::fs::write(&record, b"{broken").unwrap();
        // 一時ファイルの名前にディレクトリを置き、書き込みを失敗させる。
        let blocker = record.with_extension("json.tmp");
        std::fs::create_dir(&blocker).unwrap();
        {
            let (state, _app) = restart(&upstream, root.path()).await;
            state.flush_pending().await.unwrap();
        }
        assert_eq!(std::fs::read(&record).unwrap(), b"{broken");

        std::fs::remove_dir(&blocker).unwrap();
        let (state, app) = restart(&upstream, root.path()).await;
        let admin = build_admin_router(state.clone(), TOKEN);
        assert_eq!(deny(&admin, "repository", REPO).await, StatusCode::OK);
        assert_eq!(
            get(&app, "library/other", &digest_of(&manifest("a")))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }

    /// 使用量の表示は、保存先の確認を待たずに索引の合計を返し、確認の後にそろう。
    #[tokio::test]
    async fn stats_do_not_wait_for_the_store_to_be_checked() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let content = b"not yet indexed";
        let digest = digest_of(content);
        let path = root.path().join("blobs/sha256");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join(digest.trim_start_matches("sha256:")), content).unwrap();
        let (state, app) = start(&upstream, root.path());
        let used = || async {
            let (status, body) = request(&app, "GET", "/api/stats").await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            json["storage_bytes_used"].as_u64().unwrap()
        };

        assert_eq!(used().await, 0);
        state.layout().run_maintenance_once().await.unwrap();
        assert_eq!(used().await, content.len() as u64);
    }

    /// 期限切れの判定の途中で時刻が変わり、その補正が入っても、期限内のタグは
    /// 外れない。
    #[tokio::test]
    async fn a_clock_change_while_tags_are_judged_does_not_expire_a_recent_tag() {
        for jump in [-40 * DAY_MS, 40 * DAY_MS] {
            let (upstream, _server) = upstream_with(&["old"]).await;
            let root = tempdir().unwrap();
            let shared: Arc<std::sync::OnceLock<std::sync::Weak<AppState>>> = Default::default();
            let seen = shared.clone();
            let changed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            // 1 つ目の上流の判定の後で、時刻が変わって定期の書き出しが走る。
            let hook = super::prune::hook_at(PruneStage::ExpiredTagsJudged, move || {
                let state = seen.get().and_then(std::sync::Weak::upgrade).unwrap();
                let first = !changed.swap(true, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if first {
                        state.layout().shift_clock_for_test(jump);
                        state.layout().flush_access().await.unwrap();
                    }
                }
            });
            let state = Arc::new(
                AppState::new(routing(&upstream), root.path())
                    .with_tag_manifest_ttl(Duration::ZERO)
                    .with_prune_hook(hook),
            );
            shared.set(Arc::downgrade(&state)).unwrap();
            let app = build_router_shared(state.clone());
            assert_eq!(get(&app, REPO, "old").await.0, StatusCode::OK);
            let digest = digest_of(&manifest("old"));
            let tag = |upstream: &'static str, name: &'static str| {
                let (state, digest) = (state.clone(), digest.clone());
                async move {
                    state
                        .layout()
                        .put_tag(upstream, REPO, name, &digest)
                        .await
                        .unwrap();
                }
            };
            tag("ghcr.io", "old").await;
            state.layout().age_tags_for_test(days(31));
            // どちらの上流にも、参照したばかりのタグがある（読む順は決まっていない）。
            tag("docker.io", "recent").await;
            tag("ghcr.io", "recent").await;

            assert_eq!(expire(&state).await, 2, "{jump}");
            assert_eq!(expire(&state).await, 0, "{jump}");
            assert_eq!(catalog_tags(&app).await, ["recent", "recent"], "{jump}");
        }
    }

    /// REQ-0094: 保持期間は既定で 30 日。設定ファイルの値が配備に反映される。
    #[tokio::test]
    async fn tag_retention_is_read_from_the_config_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let data = dir.path().join("data");
        let load = |extra: &str| {
            std::fs::write(
                &path,
                format!("[storage]\npath = \"{}\"\n{extra}", data.display()),
            )
            .unwrap();
            Config::load(&path)
        };
        assert_eq!(load("").unwrap().tag_retention, days(30));
        let config = load("tag_retention = \"7d\"\n").unwrap();
        assert_eq!(config.tag_retention, days(7));
        assert_eq!(
            AppState::from_config(&config)
                .unwrap()
                .layout()
                .tag_retention(),
            days(7)
        );
        assert_eq!(
            load("tag_retention = \"24h\"\n").unwrap().tag_retention,
            days(1)
        );
        assert_eq!(
            load("tag_retention = \"3650d\"\n").unwrap().tag_retention,
            days(3650)
        );
        for bad in ["0", "0d", "23h", "3651d", "-1d", "d", "30x"] {
            assert!(
                load(&format!("tag_retention = \"{bad}\"\n")).is_err(),
                "{bad}"
            );
        }
    }

    /// REQ-0042: 保存領域の使用量は索引の合計で、配信せずに保存したマニフェストも数え、
    /// 保存先の余分なファイルは数えない。
    #[tokio::test]
    async fn stats_report_the_indexed_total_without_scanning_the_store() {
        let (upstream, _server) = upstream_with(&["a"]).await;
        let root = tempdir().unwrap();
        let (_state, app) = start(&upstream, root.path());
        std::fs::write(
            root.path()
                .join("blobs/sha256")
                .join(format!("{}.tmp.1.1", "1".repeat(64))),
            vec![0u8; 5000],
        )
        .unwrap();
        let refresh = serde_json::json!({"upstream": "docker.io", "repository": REPO, "tag": "a"});
        assert_eq!(post(&app, "/api/refresh", refresh).await, StatusCode::OK);
        let (_, body) = request(&app, "GET", "/api/stats").await;
        let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            stats["storage_bytes_used"].as_u64().unwrap(),
            manifest("a").len() as u64
        );
    }
}
