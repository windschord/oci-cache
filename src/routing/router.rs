use super::config::{RoutingConfig, Upstream};
use super::memo::RoutingMemoStore;
use super::probe::{ProbeOutcome, UpstreamProbe};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionSource {
    /// 名前空間ヒントによる解決（REQ-0001）。
    NsHint,
    /// ルーティングメモによる解決（REQ-0003）。
    Memo,
    /// 順序フォールバックによる解決（REQ-0002 / REQ-0007 / REQ-0009）。
    Fallback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub upstream: String,
    pub source: ResolutionSource,
}

#[derive(Debug, thiserror::Error)]
pub enum RoutingError {
    #[error("名前空間ヒントが示す上流レジストリ '{0}' は設定されていません")]
    UnknownUpstream(String),
    #[error("上流レジストリ '{0}' への問い合わせに失敗しました")]
    Unreachable(String),
    #[error("上流レジストリ '{0}' が問い合わせを拒否した、または想定外の応答を返しました")]
    Denied(String),
    #[error("設定されたすべての上流レジストリでリポジトリ参照が見つかりませんでした")]
    NotFoundOnAnyUpstream,
}

/// リポジトリ参照から上流レジストリを決定する。
///
/// README に記した3段の解決方式（① 名前空間ヒント → ② ルーティングメモ →
/// ③ 順序フォールバック）をそのまま実装する。
pub struct Router<P, M> {
    config: RoutingConfig,
    probe: P,
    memo: M,
    /// `memo` に書き込む際に添える世代番号。古い `Router` が再読み込み後に
    /// 古い順序の結果を書き戻すのを防ぐために使う（`RoutingMemoStore` 参照）。
    generation: u64,
}

impl<P, M> Router<P, M>
where
    P: UpstreamProbe,
    M: RoutingMemoStore,
{
    /// 設定順序がメモの記録時から変わっていれば、その場でメモを破棄する
    /// （REQ-0058）。破棄しないと、REQ-0007 が定める「設定順序が最も先で
    /// ある上流を返す」が新しい順序の下では満たされなくなる。
    pub fn new(config: RoutingConfig, probe: P, memo: M) -> Self {
        let fingerprint = order_fingerprint(&config.upstreams);
        let generation = memo.activate_order(&fingerprint);
        Self {
            config,
            probe,
            memo,
            generation,
        }
    }

    /// ルーティングメモに記録された上流を返す。上流へは問い合わせない。
    /// 保存済みの内容を、解決より前に探すときの優先順位づけに使う。
    pub fn recorded_upstream(&self, repository: &str) -> Option<String> {
        self.memo.get(repository)
    }

    pub async fn resolve(
        &self,
        repository: &str,
        ns_hint: Option<&str>,
    ) -> Result<Resolution, RoutingError> {
        // ① REQ-0001: 名前空間ヒントがあれば、それが示す上流だけに問い合わせる
        if let Some(hint) = ns_hint {
            return self.resolve_via_ns_hint(repository, hint).await;
        }

        // ② REQ-0003 / REQ-0056: 記録があればその上流へ直接問い合わせる。
        // 不存在が返れば記録を破棄して③へ進む
        if let Some(memoized_id) = self.memo.get(repository) {
            match self.config.find(&memoized_id) {
                Some(upstream) => match self.probe_with_timeout(upstream, repository).await {
                    ProbeOutcome::Found => {
                        return Ok(Resolution {
                            upstream: upstream.id.clone(),
                            source: ResolutionSource::Memo,
                        });
                    }
                    ProbeOutcome::NotFound => {
                        self.memo.discard(repository);
                    }
                    ProbeOutcome::Unreachable => {
                        return Err(RoutingError::Unreachable(upstream.id.clone()));
                    }
                    ProbeOutcome::Denied => {
                        return Err(RoutingError::Denied(upstream.id.clone()));
                    }
                },
                // 記録された上流が現在の設定から取り除かれている
                None => self.memo.discard(repository),
            }
        }

        // ③ REQ-0002 / REQ-0007 / REQ-0009
        // REQ-0004: 直近の順序フォールバックで全上流が不存在だった記録が
        // 有効期限内であれば、再探索せずに不存在を返す
        if self
            .memo
            .is_negative_cached(repository, tokio::time::Instant::now())
        {
            return Err(RoutingError::NotFoundOnAnyUpstream);
        }

        match self.resolve_via_fallback(repository).await {
            Err(RoutingError::NotFoundOnAnyUpstream) => {
                // `negative_cache_ttl` は設定ファイル経由で任意の大きさを
                // 指定できる。`Instant` の加算は表現可能な範囲を超えると
                // パニックするため、超える場合は記録自体を諦める（CodeRabbit
                // レビュー指摘）。次回の要求は③からやり直すだけで、誤って
                // 不存在のまま固定されるわけではない。
                if let Some(expires_at) =
                    tokio::time::Instant::now().checked_add(self.config.negative_cache_ttl)
                {
                    self.memo
                        .put_negative(repository, expires_at, self.generation);
                }
                Err(RoutingError::NotFoundOnAnyUpstream)
            }
            other => other,
        }
    }

    async fn resolve_via_ns_hint(
        &self,
        repository: &str,
        hint: &str,
    ) -> Result<Resolution, RoutingError> {
        let upstream = self
            .config
            .find(hint)
            .ok_or_else(|| RoutingError::UnknownUpstream(hint.to_string()))?;
        match self.probe_with_timeout(upstream, repository).await {
            ProbeOutcome::Unreachable => Err(RoutingError::Unreachable(upstream.id.clone())),
            ProbeOutcome::Denied => Err(RoutingError::Denied(upstream.id.clone())),
            ProbeOutcome::Found | ProbeOutcome::NotFound => Ok(Resolution {
                upstream: upstream.id.clone(),
                source: ResolutionSource::NsHint,
            }),
        }
    }

    /// 設定順序で問い合わせ、最初に成功した上流を採用する。応答しない上流は
    /// REQ-0057 により失敗として扱い、次の上流へ進める。
    ///
    /// 到達不能な上流が1件でもあれば、不存在を確認できていないので
    /// `NotFoundOnAnyUpstream` ではなく `Unreachable` を返す。
    async fn resolve_via_fallback(&self, repository: &str) -> Result<Resolution, RoutingError> {
        let mut unreachable_upstream: Option<String> = None;
        let mut denied_upstream: Option<String> = None;
        for upstream in &self.config.upstreams {
            match self.probe_with_timeout(upstream, repository).await {
                ProbeOutcome::Found => {
                    self.memo.put(repository, &upstream.id, self.generation); // REQ-0003
                    return Ok(Resolution {
                        upstream: upstream.id.clone(),
                        source: ResolutionSource::Fallback,
                    });
                }
                ProbeOutcome::Unreachable => {
                    unreachable_upstream.get_or_insert_with(|| upstream.id.clone());
                }
                ProbeOutcome::Denied => {
                    denied_upstream.get_or_insert_with(|| upstream.id.clone());
                }
                ProbeOutcome::NotFound => {}
            }
        }
        // 拒否が1件でもあれば、一時的な不調より優先して報告する（保存済みの内容を
        // stale として返す根拠にさせない）
        if let Some(id) = denied_upstream {
            return Err(RoutingError::Denied(id));
        }
        match unreachable_upstream {
            Some(id) => Err(RoutingError::Unreachable(id)),
            None => Err(RoutingError::NotFoundOnAnyUpstream),
        }
    }

    async fn probe_with_timeout(&self, upstream: &Upstream, repository: &str) -> ProbeOutcome {
        tokio::time::timeout(
            self.config.probe_timeout,
            self.probe.probe(upstream, repository),
        )
        .await
        // REQ-0057: 待ち時間を超えたら失敗として扱う
        .unwrap_or(ProbeOutcome::Unreachable)
    }
}

fn order_fingerprint(upstreams: &[Upstream]) -> String {
    upstreams
        .iter()
        .map(|upstream| upstream.id.as_str())
        .collect::<Vec<_>>()
        .join("\u{0}")
}
