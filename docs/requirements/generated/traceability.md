# トレーサビリティマトリクス（自動生成 / 手で編集しないこと）

ユーザーストーリー → 要求 → 検証手段。テストの合格条件はこの表がすべて埋まっていること。
取下げ（dropped）のストーリーは達成対象外のため掲載しない。

| ストーリー | 要求 | 要求文 | 検証手段 | サーバ経由 |
|------------|------|--------|----------|------------|
| US-001 | REQ-0002 | 名前空間ヒントが無くルーティングメモにも記録が無いリポジトリ参照を要求された時、システムは設定された順序で上流レジストリに問い合わせ、最初に成功応答を返した上流の結果をクライアントへ返さなければならない | test:tests/routing.rs::ordered_fallback_returns_first_success | - |
| US-001 | REQ-0003 | 順序フォールバックによって上流レジストリが確定した時、システムはリポジトリ参照と上流レジストリの対応を記録し、以降の同一リポジトリ参照への要求では探索を行わず記録された上流へ問い合わせなければならない | test:tests/routing.rs::routing_memo_skips_probe_on_second_request | - |
| US-001 | REQ-0006 | システムはクライアントが指定するイメージ参照に、上流レジストリを識別するための追加のパス要素を要求してはならない | server-test:tests/routing.rs::pull_path_has_no_upstream_prefix | ○ |
| US-001 | REQ-0007 | 同一のリポジトリ参照が複数の上流レジストリに存在する時、システムは設定順序が最も先である上流レジストリの応答を返さなければならない | test:tests/routing.rs::name_collision_resolved_by_configured_order, server-test:tests/cache.rs::name_collision_keeps_the_configured_order_when_a_later_upstream_is_cached | ○ |
| US-001 | REQ-0008 | システムは docker.io、ghcr.io、quay.io の3つの上流レジストリへの問い合わせに対応しなければならない | test:tests/routing.rs::all_configured_upstreams_reachable | - |
| US-001 | REQ-0009 | 運用者が上流レジストリの識別子を順序付きで設定した時、システムは設定された順序を上流レジストリへの問い合わせ順序として使用しなければならない | test:tests/routing.rs::configured_upstream_order_is_used | - |
| US-001 | REQ-0030 | システムは OCI Distribution Specification が定める取得系エンドポイントに準拠して応答しなければならない | test:tests/conformance.rs::oci_distribution_spec_pull_suite | - |
| US-001 | REQ-0033 | クライアントが Accept ヘッダで受け入れ可能なメディアタイプを指定した時、システムは指定された範囲に含まれるメディアタイプでマニフェストを返さなければならない | server-test:tests/conformance.rs::manifest_media_type_negotiation, server-test:tests/cache.rs::stored_tag_without_media_type_is_not_acceptable_for_a_disjoint_accept | ○ |
| US-001 | REQ-0034 | 要求されたマニフェストがマニフェストリストである時、システムはプラットフォームの選択を行わずマニフェストリストのまま返さなければならない | server-test:tests/conformance.rs::manifest_list_passed_through_unmodified | ○ |
| US-001 | REQ-0036 | クライアントが書き込み系エンドポイントへ要求を送信した時、システムは HTTP 405 Method Not Allowed を返さなければならない | server-test:tests/conformance.rs::push_request_is_rejected_as_not_allowed | ○ |
| US-001 | REQ-0054 | 運用者が証明書と秘密鍵を設定した時、システムは TLS による接続を受け付けなければならない | server-test:tests/platform.rs::tls_listener_accepts_configured_certificate | ○ |
| US-001 | REQ-0056 | 記録された上流レジストリがリポジトリ参照に対して不存在を返した時、システムはその記録を破棄して順序フォールバックを再実行しなければならない | test:tests/routing.rs::routing_memo_discarded_when_recorded_upstream_misses | - |
| US-001 | REQ-0057 | 上流レジストリへの問い合わせが設定された待ち時間を超えて応答しない時、システムはその上流レジストリを失敗として扱い、順序フォールバックを次の上流レジストリへ進めなければならない | test:tests/routing.rs::unresponsive_upstream_advances_to_next | - |
| US-001 | REQ-0058 | 上流レジストリの設定順序が変更された時、システムはルーティングメモの記録を破棄し、以降の要求では順序フォールバックを再実行しなければならない | test:tests/routing.rs::routing_memo_discarded_when_upstream_order_changes | - |
| US-001 | REQ-0059 | システムは上流レジストリへの問い合わせの既定の待ち時間を5秒としなければならない | test:tests/routing.rs::upstream_probe_timeout_default_is_5_seconds | - |
| US-001 | REQ-0078 | システムは docker.io 以外の上流（ghcr.io、quay.io）も、クライアントのレジストリごとのミラー設定（containerd の hosts.toml）を通じて、イメージ参照を書き換えずに経由できなければならない | server-test:tests/routing.rs::ns_hint_for_ghcr_and_quay_reaches_each_upstream_without_rewriting_the_reference, review:README.md のクライアント設定の説明が hosts.toml の構成と一致することの確認手順 | ○ |
| US-002 | REQ-0001 | クライアントが名前空間ヒントを付与して要求を送信した時、システムは名前空間ヒントが示す上流レジストリのみに問い合わせなければならない | test:tests/routing.rs::ns_hint_selects_single_upstream | - |
| US-002 | REQ-0006 | システムはクライアントが指定するイメージ参照に、上流レジストリを識別するための追加のパス要素を要求してはならない | server-test:tests/routing.rs::pull_path_has_no_upstream_prefix | ○ |
| US-002 | REQ-0030 | システムは OCI Distribution Specification が定める取得系エンドポイントに準拠して応答しなければならない | test:tests/conformance.rs::oci_distribution_spec_pull_suite | - |
| US-002 | REQ-0032 | システムはマニフェストの応答に Docker-Content-Digest ヘッダを含め、その値を応答本文から計算したダイジェストと一致させなければならない | server-test:tests/conformance.rs::content_digest_header_matches_body | ○ |
| US-002 | REQ-0033 | クライアントが Accept ヘッダで受け入れ可能なメディアタイプを指定した時、システムは指定された範囲に含まれるメディアタイプでマニフェストを返さなければならない | server-test:tests/conformance.rs::manifest_media_type_negotiation, server-test:tests/cache.rs::stored_tag_without_media_type_is_not_acceptable_for_a_disjoint_accept | ○ |
| US-002 | REQ-0034 | 要求されたマニフェストがマニフェストリストである時、システムはプラットフォームの選択を行わずマニフェストリストのまま返さなければならない | server-test:tests/conformance.rs::manifest_list_passed_through_unmodified | ○ |
| US-002 | REQ-0035 | クライアントが Range ヘッダを指定して blob を要求した時、システムは指定された範囲のみを返さなければならない | server-test:tests/conformance.rs::range_request_returns_partial_content, server-test:tests/cache.rs::range_request_on_a_stored_blob_returns_partial_content_without_the_upstream | ○ |
| US-002 | REQ-0078 | システムは docker.io 以外の上流（ghcr.io、quay.io）も、クライアントのレジストリごとのミラー設定（containerd の hosts.toml）を通じて、イメージ参照を書き換えずに経由できなければならない | server-test:tests/routing.rs::ns_hint_for_ghcr_and_quay_reaches_each_upstream_without_rewriting_the_reference, review:README.md のクライアント設定の説明が hosts.toml の構成と一致することの確認手順 | ○ |
| US-003 | REQ-0009 | 運用者が上流レジストリの識別子を順序付きで設定した時、システムは設定された順序を上流レジストリへの問い合わせ順序として使用しなければならない | test:tests/routing.rs::configured_upstream_order_is_used | - |
| US-003 | REQ-0017 | 利用者が Web UI から再取得を指示した時、システムは有効期間の残りにかかわらず上流レジストリへ問い合わせ、保存内容を更新しなければならない | server-test:tests/ui.rs::force_refresh_bypasses_remaining_ttl | ○ |
| US-003 | REQ-0018 | 運用者がタグ参照マニフェストまたはネガティブキャッシュの有効期間を設定した時、システムは既定値ではなく設定された値を有効期間として使用しなければならない | test:tests/cache.rs::configured_ttl_overrides_default | - |
| US-003 | REQ-0022 | システムは保存するタグの情報を上流レジストリごとに分離して管理しなければならない | test:tests/storage.rs::tag_namespace_is_separated_per_upstream | - |
| US-003 | REQ-0040 | 利用者が Web UI を開いた時、システムは保存済みのリポジトリ参照とタグの一覧を表示しなければならない | server-test:tests/ui.rs::catalog_lists_stored_repositories, server-test:tests/access.rs::catalog_marks_denied_entries_without_hiding_them | ○ |
| US-003 | REQ-0041 | Web UI が保存済みのイメージを表示する時、システムはその取得元である上流レジストリを併せて表示しなければならない | server-test:tests/ui.rs::image_entry_shows_source_upstream | ○ |
| US-003 | REQ-0042 | 利用者が Web UI を開いた時、システムはキャッシュの命中回数と不命中回数、および保存領域の使用量を表示しなければならない | server-test:tests/ui.rs::stats_endpoint_reports_hit_and_miss | ○ |
| US-003 | REQ-0044 | 監視系がメトリクスの取得を要求した時、システムは Prometheus 形式でキャッシュ統計を返さなければならない | server-test:tests/ui.rs::metrics_endpoint_exposes_prometheus_format | ○ |
| US-003 | REQ-0045 | 利用者が強制再取得を指示した時、システムは同一のイメージに対する次の強制再取得の指示を、設定された抑止時間が経過するまで受け付けてはならない | server-test:tests/ui.rs::force_refresh_rejected_within_cooldown | ○ |
| US-003 | REQ-0046 | システムは強制再取得を受け付けない抑止時間の既定を60秒としなければならない | test:tests/ui.rs::force_refresh_cooldown_default_is_60_seconds | - |
| US-003 | REQ-0047 | 強制再取得の抑止時間が経過していない時、システムは Web UI 上で強制再取得の操作を実行できない状態として表示しなければならない | server-test:tests/ui.rs::force_refresh_control_disabled_during_cooldown | ○ |
| US-003 | REQ-0058 | 上流レジストリの設定順序が変更された時、システムはルーティングメモの記録を破棄し、以降の要求では順序フォールバックを再実行しなければならない | test:tests/routing.rs::routing_memo_discarded_when_upstream_order_changes | - |
| US-004 | REQ-0003 | 順序フォールバックによって上流レジストリが確定した時、システムはリポジトリ参照と上流レジストリの対応を記録し、以降の同一リポジトリ参照への要求では探索を行わず記録された上流へ問い合わせなければならない | test:tests/routing.rs::routing_memo_skips_probe_on_second_request | - |
| US-004 | REQ-0004 | すべての上流レジストリが対象のリポジトリ参照に対して不存在を返した時、システムはその結果を有効期間付きで記録し、有効期間内は上流レジストリへ再問い合わせせずに不存在を返さなければならない | test:tests/routing.rs::negative_cache_suppresses_reprobe | - |
| US-004 | REQ-0005 | システムはネガティブキャッシュの既定の有効期間を30分としなければならない | test:tests/routing.rs::negative_cache_default_ttl_is_30_minutes | - |
| US-004 | REQ-0010 | 上流レジストリから blob を取得した時、システムはその blob をダイジェストを鍵として保存し、以降の同一ダイジェストへの要求に対して上流レジストリへ問い合わせずに応答しなければならない | test:tests/cache.rs::blob_served_from_store_without_upstream_call, server-test:tests/cache.rs::stored_blob_is_served_through_the_server_while_upstream_is_down, server-test:tests/cache.rs::cache_hits_through_the_server_make_no_upstream_requests | ○ |
| US-004 | REQ-0011 | クライアントがタグを指定してマニフェストを要求し、かつ保存済みマニフェストの有効期間が経過している時、システムは上流レジストリへ再問い合わせしなければならない | test:tests/cache.rs::expired_tag_manifest_triggers_revalidation, server-test:tests/cache.rs::expired_tag_manifest_is_revalidated_through_the_server, server-test:tests/cache.rs::expired_tag_manifest_matching_head_digest_skips_get, server-test:tests/cache.rs::expired_tag_manifest_with_changed_head_digest_fetches_new_content, server-test:tests/cache.rs::expired_tag_manifest_falls_back_to_get_when_head_has_no_digest, server-test:tests/cache.rs::expired_tag_manifest_is_not_served_when_head_is_denied, server-test:tests/cache.rs::expired_tag_manifest_is_fetched_by_get_when_only_head_is_rejected | ○ |
| US-004 | REQ-0012 | クライアントがダイジェストを指定してマニフェストを要求した時、システムは保存済みマニフェストが存在すれば有効期間を確認せずに応答しなければならない | test:tests/cache.rs::digest_manifest_never_revalidated, server-test:tests/cache.rs::cache_hits_through_the_server_make_no_upstream_requests | ○ |
| US-004 | REQ-0014 | 上流レジストリへの問い合わせが失敗した時、システムは保存済みの内容が存在すればそれを返し、その応答が再検証されていないことをクライアントへ示さなければならない | test:tests/cache.rs::stale_content_served_when_upstream_unreachable, server-test:tests/cache.rs::expired_tag_manifest_is_served_stale_through_the_server_while_upstream_is_down, server-test:tests/cache.rs::expired_tag_manifest_is_not_served_when_upstream_denies_access, server-test:tests/cache.rs::stale_is_not_served_when_the_probe_is_denied_and_the_fetch_is_missing_or_refused, server-test:tests/cache.rs::expired_tag_manifest_is_served_stale_when_the_refetch_hangs, test:tests/routing.rs::probe_separates_transient_failure_from_denial | ○ |
| US-004 | REQ-0015 | システムはタグを指定して取得したマニフェストの既定の有効期間を30分としなければならない | test:tests/cache.rs::tag_manifest_default_ttl_is_30_minutes | - |
| US-004 | REQ-0016 | 運用者が上流レジストリの認証情報を設定した時、システムは当該上流レジストリへの問い合わせにその認証情報を使用しなければならない | test:tests/cache.rs::configured_credentials_used_for_upstream_request | - |
| US-004 | REQ-0017 | 利用者が Web UI から再取得を指示した時、システムは有効期間の残りにかかわらず上流レジストリへ問い合わせ、保存内容を更新しなければならない | server-test:tests/ui.rs::force_refresh_bypasses_remaining_ttl | ○ |
| US-004 | REQ-0018 | 運用者がタグ参照マニフェストまたはネガティブキャッシュの有効期間を設定した時、システムは既定値ではなく設定された値を有効期間として使用しなければならない | test:tests/cache.rs::configured_ttl_overrides_default | - |
| US-004 | REQ-0045 | 利用者が強制再取得を指示した時、システムは同一のイメージに対する次の強制再取得の指示を、設定された抑止時間が経過するまで受け付けてはならない | server-test:tests/ui.rs::force_refresh_rejected_within_cooldown | ○ |
| US-005 | REQ-0021 | 複数の上流レジストリから取得したイメージが同一ダイジェストの blob を含む時、システムはその blob を1つだけ保存しなければならない | test:tests/storage.rs::identical_blob_stored_once_across_upstreams | - |
| US-005 | REQ-0023 | 保存済みデータの合計サイズが設定された上限に達した時、システムは最終参照時刻が古い blob から順に削除しなければならない | test:tests/storage.rs::eviction_removes_least_recently_used_blob, test:tests/storage.rs::access_records_survive_restart_after_flush, test:tests/storage.rs::recently_hit_blob_survives_eviction, test:tests/storage.rs::eviction_lowers_usage_to_the_low_watermark, test:tests/storage.rs::tag_referenced_manifest_is_not_evicted, test:tests/storage.rs::eviction_skips_a_blob_referenced_after_it_was_selected, server-test:tests/cache.rs::served_manifest_and_blob_are_recorded_in_the_storage_index, test:tests/storage.rs::recording_a_hit_does_not_create_a_record_for_a_vanished_blob, server-test:tests/cache.rs::a_cache_hit_through_the_server_keeps_the_blob_from_eviction | ○ |
| US-005 | REQ-0025 | マニフェストが削除または置換された時、システムはどのマニフェストからも参照されなくなった blob を削除しなければならない | test:tests/storage.rs::unreferenced_blob_is_collected, test:tests/storage.rs::gc_still_follows_an_image_index_larger_than_the_derivation_limit, test:tests/storage.rs::gc_skips_temp_files_in_the_blob_directory, test:tests/storage.rs::startup_removes_leftover_temp_files, test:tests/storage.rs::tag_replacement_collects_only_what_the_old_manifest_released, test:tests/storage.rs::removed_tag_releases_its_blobs | - |
| US-005 | REQ-0026 | システムは保存領域の使用量の既定の上限を、保存先ファイルシステムの全容量の50パーセントとしなければならない | test:tests/storage.rs::default_capacity_is_half_of_filesystem | - |
| US-005 | REQ-0027 | 運用者が保存領域の上限を設定した時、システムは既定値ではなく設定された値を上限として使用しなければならない | test:tests/storage.rs::configured_capacity_overrides_default, test:tests/storage.rs::storage_capacity_from_the_config_file_is_applied | - |
| US-005 | REQ-0028 | 退避によって削除された blob が以降の要求で必要になった時、システムは記録された上流レジストリからその blob を再取得しなければならない | test:tests/storage.rs::evicted_blob_is_refetched_on_demand, server-test:tests/cache.rs::evicted_blob_is_refetched_by_the_server | ○ |
| US-005 | REQ-0074 | システムは容量超過の blob の退避、参照されなくなったマニフェストと blob の回収、取得途中の残骸の削除、アクセス記録の永続化を、クライアントからの要求の処理とは別に定期的に実行しなければならない | test:tests/storage.rs::maintenance_default_schedule_matches_the_requirement, test:tests/storage.rs::eviction_stops_exactly_at_ninety_percent_of_capacity, test:tests/storage.rs::temp_files_become_stale_after_one_hour, test:tests/storage.rs::eviction_continues_past_a_candidate_that_cannot_be_removed, test:tests/storage.rs::housekeeping_runs_the_other_steps_when_collection_fails, test:tests/storage.rs::failed_eviction_keeps_the_reference_order, test:tests/storage.rs::background_maintenance_evicts_when_capacity_is_exceeded, test:tests/storage.rs::background_maintenance_evicts_periodically_without_notification, test:tests/storage.rs::background_maintenance_flushes_access_records_periodically, test:tests/storage.rs::background_maintenance_runs_housekeeping_periodically, test:tests/storage.rs::maintenance_task_is_restarted_after_a_panic, test:tests/storage.rs::background_maintenance_collects_released_content_after_tag_replacement, test:tests/storage.rs::tag_replacement_does_not_collect_inside_the_request, test:tests/storage.rs::housekeeping_removes_only_old_temp_files, test:tests/storage.rs::maintenance_reconciles_the_index_with_the_disk, test:tests/storage.rs::exceeding_capacity_wakes_the_maintenance_waiter, test:tests/storage.rs::within_capacity_does_not_wake_the_maintenance_waiter | - |
| US-005 | REQ-0075 | システムはアクセス記録を保持する索引ファイル（index.redb）の肥大化を抑える最適化を、定期的に実行しなければならない | test:tests/storage.rs::maintenance_compacts_the_access_index, test:tests/storage.rs::housekeeping_runs_the_index_compaction | - |
| US-006 | REQ-0043 | システムは Web UI の静的資産を実行ファイルに埋め込み、追加のファイル配置を伴わずに配信しなければならない | server-test:tests/ui.rs::assets_served_from_embedded_bundle | ○ |
| US-006 | REQ-0050 | システムは外部のデータベースと追加の常駐プロセスを必要とせず、単一の実行ファイルで動作しなければならない | review:配布物が単一実行ファイルであることの確認手順 | - |
| US-006 | REQ-0051 | システムは blob を上流レジストリから取得してクライアントへ中継する時、その blob の全体を主記憶上に保持してはならない | test:tests/platform.rs::large_blob_relay_does_not_buffer_whole_body | - |
| US-006 | REQ-0053 | システムは linux/arm64 と linux/amd64 の双方で動作する実行ファイルを提供しなければならない | review:双方のアーキテクチャ向け成果物が生成されることの確認手順 | - |
| US-006 | REQ-0055 | システムは常駐メモリの使用量に自身で上限を設けず、実行環境が課す制限に従って動作しなければならない | review:独自のメモリ上限機構を持たないことを確認するコードレビュー手順 | - |
| US-007 | REQ-0013 | 上流レジストリから取得したイメージが認証情報なしでは取得できないものである時、システムはその内容を保存してはならない | test:tests/cache.rs::authenticated_content_is_not_persisted, test:tests/cache.rs::expired_tag_manifest_is_not_served_when_made_private_even_if_credentialed_head_matches, server-test:tests/cache.rs::expired_tag_manifest_is_not_served_stale_when_denial_is_followed_by_throttling | ○ |
| US-007 | REQ-0019 | システムは認証情報を用いない問い合わせで取得できることを確認できたイメージに限り、その内容を保存しなければならない | test:tests/cache.rs::persistence_requires_anonymous_pull_success | - |
| US-007 | REQ-0031 | システムは OCI Distribution Specification が定める書き込み系エンドポイントを実装してはならない | server-test:tests/conformance.rs::push_endpoints_are_absent | ○ |
| US-007 | REQ-0060 | 拒否リストに登録されたリポジトリ参照またはダイジェストに該当する取得要求を受けた時、システムは保存済みの内容が保持期限内であっても内容を返さず、HTTP 403 Forbidden を返さなければならない。タグ参照が拒否リストに登録されたダイジェストのマニフェストを指す場合も該当とする | server-test:tests/access.rs::denied_repository_is_not_served_even_when_cached, server-test:tests/access.rs::denied_digest_is_not_served_even_when_cached, server-test:tests/access.rs::tag_resolving_to_denied_digest_is_not_served, server-test:tests/access.rs::denied_repository_cannot_be_refreshed, server-test:tests/access.rs::path_spellings_cannot_bypass_a_repository_denial, server-test:tests/access.rs::digests_are_matched_in_canonical_form_only, server-test:tests/access.rs::single_element_repository_is_denied_as_library_path, server-test:tests/access.rs::dot_segments_are_rejected_when_registering | ○ |
| US-007 | REQ-0061 | 運用者が拒否リストへ対象を登録した時、システムはその応答を返した時点以降の取得要求から拒否を有効にしなければならない | server-test:tests/access.rs::denial_takes_effect_immediately_after_registration | ○ |
| US-007 | REQ-0062 | システムは拒否リストの登録内容を再起動後も保持し、運用者が解除するまで拒否を有効にしなければならない | server-test:tests/access.rs::denylist_survives_restart | ○ |
| US-007 | REQ-0063 | システムは拒否リストの登録・解除・一覧を、クライアント向けの待ち受けとは別の管理用待ち受けでのみ受け付けなければならない | server-test:tests/access.rs::admin_operations_not_available_on_client_listener | ○ |
| US-007 | REQ-0064 | 管理用待ち受けが拒否リストの操作を受けた時、システムは設定された管理用トークンを Authorization ヘッダで示した要求だけを受け付け、示さない要求と一致しない要求には HTTP 401 Unauthorized を返さなければならない | server-test:tests/access.rs::admin_operation_without_token_is_unauthorized, server-test:tests/access.rs::admin_operation_with_wrong_token_is_unauthorized | ○ |
| US-007 | REQ-0065 | 管理用トークンが設定されていない時、システムは管理用待ち受けを開始してはならない。この時も、すでに登録された拒否は有効に保たなければならない | test:tests/access.rs::admin_listener_is_disabled_without_token | - |
| US-007 | REQ-0066 | システムは管理用待ち受けの既定の宛先を、ループバックアドレスの 127.0.0.1:5001 としなければならない | test:tests/access.rs::admin_listen_defaults_to_loopback | - |
| US-007 | REQ-0067 | システムは 16 文字に満たない管理用トークンを受け付けず、起動を失敗させなければならない | test:tests/access.rs::admin_token_shorter_than_16_characters_is_rejected | - |
| US-007 | REQ-0068 | 運用者が管理用待ち受けで Web UI を開いた時、システムは拒否リストの一覧を表示し、登録と解除の操作を提供しなければならない | server-test:tests/access.rs::admin_ui_offers_denylist_controls | ○ |
| US-007 | REQ-0069 | 運用者がキャッシュ済みのイメージのリポジトリ参照とタグを指定して拒否リストへ登録した時、システムはそのタグ名でのマニフェスト取得要求に、保存済みの内容が保持期限内であっても内容を返さず、上流レジストリへも問い合わせずに HTTP 403 Forbidden を返さなければならない。キャッシュにないタグ、および形式が正しくないタグは登録を受け付けない | server-test:tests/access.rs::denied_tag_is_not_served_even_when_cached, server-test:tests/access.rs::tag_that_is_not_cached_or_malformed_is_rejected, server-test:tests/access.rs::denied_tag_stays_denied_after_it_points_elsewhere, server-test:tests/access.rs::tag_denial_covers_sha512_and_skips_unsupported_digests, server-test:tests/access.rs::tag_denied_while_a_fetch_is_in_flight_denies_what_it_resolved, server-test:tests/access.rs::single_element_tag_is_denied_as_library_path | ○ |
| US-007 | REQ-0070 | 運用者がタグを拒否リストへ登録した時、システムはその時点でそのタグが指しているマニフェスト（マニフェストリストの場合は子のマニフェストを含む）のダイジェストも、そのタグに由来するものとして拒否しなければならない。タグ名と導出したダイジェストは 1 回の書き込みで登録し、途中の状態を永続化してはならず、再起動後も同じ状態を保たなければならない | server-test:tests/access.rs::denying_a_tag_also_denies_its_manifest_digests, server-test:tests/access.rs::denying_an_image_index_tag_denies_its_child_manifests, server-test:tests/access.rs::tag_denial_and_derived_digests_survive_restart, server-test:tests/access.rs::denying_library_tag_also_denies_content_stored_under_short_name, server-test:tests/access.rs::long_single_element_tag_can_be_denied_through_the_admin_api, test:tests/storage.rs::tag_contents_does_not_read_manifests_larger_than_the_limit, test:tests/storage.rs::tag_contents_fails_when_the_derivation_cannot_follow_a_reference, server-test:tests/access.rs::denying_a_tag_whose_manifest_cannot_be_read_fails_and_can_be_retried, server-test:tests/access.rs::tag_denial_covers_every_upstream_that_holds_the_tag, server-test:tests/access.rs::tag_denial_covers_single_element_name_stored_on_other_upstream | ○ |
| US-007 | REQ-0071 | システムはタグの拒否で、そのタグが指す config と層（layer）のダイジェストを、運用者が指定した場合に限って拒否しなければならない。指定しない場合、他のイメージと共有されている層の取得を妨げてはならない | server-test:tests/access.rs::layers_are_denied_only_when_requested, server-test:tests/access.rs::layer_denial_follows_image_index_children | ○ |
| US-007 | REQ-0072 | 運用者がタグの拒否を解除した時、システムはそのタグだけに由来する拒否もまとめて解除しなければならない。他のタグの拒否や運用者の直接登録でも拒否されているダイジェストは、拒否を続けなければならない。タグに由来するだけのダイジェストを、タグを解除せずに単独で解除する操作は受け付けてはならない | server-test:tests/access.rs::lifting_a_tag_denial_keeps_digests_denied_by_other_entries, server-test:tests/access.rs::derived_digest_cannot_be_lifted_on_its_own, server-test:tests/access.rs::lifting_a_direct_digest_denial_keeps_the_tag_derived_denial | ○ |
| US-007 | REQ-0073 | 運用者が管理用待ち受けで Web UI を開いた時、システムはキャッシュ済みのイメージとタグの一覧を提示し、選んだタグの拒否と、その解除の操作を提供しなければならない。タグ以外の対象は、運用者が選ぶ操作と分けて提供しなければならない | server-test:tests/access.rs::admin_images_lists_cached_tags, server-test:tests/access.rs::admin_ui_offers_tag_selection | ○ |
| US-008 | REQ-0024 | 上流レジストリから blob を取得した時、システムは受信した内容から計算したダイジェストが要求したダイジェストと一致しない場合、その内容を保存せず誤りを返さなければならない | test:tests/storage.rs::digest_mismatch_rejects_and_does_not_store | - |
| US-008 | REQ-0029 | ダイジェストを指定してマニフェストを上流レジストリから取得した時、システムは受信した内容から計算したダイジェストが要求したダイジェストと一致しない場合、その内容を保存せず誤りを返さなければならない | test:tests/storage.rs::manifest_digest_mismatch_rejects_and_does_not_store | - |
| US-008 | REQ-0076 | タグを指定してマニフェストを上流から取得した時、上流が返した Docker-Content-Digest と、受信内容から計算したダイジェストが一致しない場合、システムはその内容を保存せず誤りを返さなければならない | server-test:tests/cache.rs::tag_manifest_with_mismatched_digest_header_is_rejected_and_not_stored, server-test:tests/cache.rs::tag_manifest_digest_mismatch_is_not_masked_by_stale_content, server-test:tests/cache.rs::tag_manifest_with_malformed_digest_header_is_not_treated_as_mismatch, server-test:tests/cache.rs::tag_manifest_with_matching_digest_header_is_stored_and_served | ○ |
| US-008 | REQ-0077 | システムは定期メンテナンスで保存済みの blob とマニフェストの一部を抜き取って検査し、内容から計算したダイジェストが保存名と一致しないものを削除しなければならない | server-test:tests/storage.rs::corrupted_blob_is_removed_and_refetched_through_the_server, test:tests/storage.rs::integrity_sampling_keeps_intact_content, test:tests/storage.rs::integrity_sampling_stops_at_the_limit_and_continues_next_time, test:tests/storage.rs::integrity_sampling_reads_an_oversized_first_item, test:tests/storage.rs::integrity_sampling_removes_corrupted_manifests_and_blobs, test:tests/storage.rs::integrity_sampling_defaults_match_the_requirement, test:tests/storage.rs::integrity_sampling_does_not_block_other_maintenance, test:tests/storage.rs::integrity_sampling_rotates_unchecked_start_between_runs, test:tests/storage.rs::integrity_sampling_keeps_an_entry_replaced_after_it_was_read, test:tests/storage.rs::integrity_sampling_keeps_an_entry_replaced_just_before_removal, test:tests/storage.rs::integrity_sampling_quarantine_survives_temp_file_cleanup, test:tests/storage.rs::integrity_sampling_removes_leftover_quarantine_files, test:tests/storage.rs::integrity_sampling_covers_sha512_content, test:tests/storage.rs::integrity_sampling_restores_the_record_when_removal_fails, test:tests/storage.rs::integrity_sampling_does_not_count_what_was_already_gone, test:tests/storage.rs::gc_defers_when_a_live_tag_manifest_was_removed_by_the_sampler | ○ |
| US-009 | REQ-0020 | システムは保存するデータの配置を OCI Image Layout 仕様に準拠させなければならない | test:tests/storage.rs::layout_conforms_to_oci_image_layout | - |

## ストーリー未紐付けの有効要求

- なし

## カバレッジ

- 検証手段が定義された有効要求: 72/72（100%）
- サーバ経路を通る検証（server-test）がある有効要求: 38/72

## サーバ経由の検証がない有効な機能要求

server-test を持たない要求（部品の単体テスト・手動・レビューのみ）。配信経路への結線が未確認の可能性がある。

- REQ-0001: 名前空間ヒントの優先
- REQ-0002: 順序フォールバックによる上流決定
- REQ-0003: ルーティングメモによる探索の省略
- REQ-0004: 不存在結果の記録
- REQ-0009: 上流レジストリと問い合わせ順序の設定
- REQ-0016: 上流認証情報の利用
- REQ-0018: 有効期間の明示指定
- REQ-0025: 参照されない blob の回収
- REQ-0027: 保存領域上限の明示指定
- REQ-0056: ルーティングメモの破棄と再解決
- REQ-0057: 応答しない上流レジストリの打ち切り
- REQ-0058: 設定順序の変更によるルーティングメモの破棄
- REQ-0074: 保存領域の定期メンテナンス
