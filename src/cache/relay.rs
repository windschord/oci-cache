//! 保存せずに中継する blob を、1 本の上流の取得から複数のクライアントへ配る（REQ-0091 / REQ-0092）。
//!
//! 空き容量が下限を割って中継だけを行う間は、blob を保存しないため、同じダイジェストへの
//! 同時の要求を「保存の完了を待って保存済みを返す」形ではまとめられない。まとめないと、
//! 要求の数だけ上流へ同じ blob を取りに行き、取得の枠（REQ-0091）も要求の数だけ使う
//! （REQ-0091 の「同じダイジェストへの同時の要求は 1 回の取得にまとめる」に反する）。
//! そこで、中継の取得ごとに 1 つの [`RelayFlight`] を作り、上流を読む 1 つの作業（pump）が
//! 読んだ内容を、購読する全てのクライアントへ配る。
//!
//! # 主記憶の上限（REQ-0051）
//!
//! blob 全体は持たない。pump が読み進めた内容は、全ての購読者が読み終えるまでの
//! 短いリング（先頭が最も遅い購読者の位置）にだけ置き、読み終えた分から捨てる。
//! 最も遅い購読者より先の分は [`RELAY_MAX_LAG_CHUNKS`] 個かつ [`RELAY_MAX_LAG_BYTES`] 未満
//! （1 個がそれより大きい時は 1 個）に収まる。先頭の同じ量だけは、後から加わる購読者のために、
//! 読み終えた後も残す。pump は、最も遅い購読者が追いつくまで、上流を読み進めない。
//!
//! # 遅い購読者
//!
//! - 購読者が 1 つだけの時は、ただの背圧である。遅くても進んでいる限り、切らない
//!   （止まった接続は書き込み停止の期限（REQ-0096）が打ち切る）。
//! - 購読者が複数の時、最も速い購読者より [`RELAY_MAX_LAG_CHUNKS`] 個（または
//!   [`RELAY_MAX_LAG_BYTES`]）以上遅れた購読者は切り離す。切り離した購読者の本文は
//!   エラーで終わる（クライアントには、完結した応答ではなく途中で切れた転送に見える）。
//!   遅い 1 つのために、他の購読者が進めない状態を続けないための仕組みである。
//!   同じ速さで進む購読者の間には遅れが生じないので、互いに切り離し合うことはない。
//!
//! # 後から加わる購読者
//!
//! 途中から加わった購読者は、すでに配った内容を受け取り直せない（全体を残すと blob 全体を
//! 主記憶に載せることになる。REQ-0051）。そのため、取得の先頭の部分（遅れの上限と同じ
//! 量。読み終えた後も残す）が捨てられる前、かつ最も速い購読者がその半分も進んでいない
//! 間だけ、既存の取得へ加われ、先頭から受け取る。それを過ぎた後に来た要求は、自分の
//! 取得を始める（取得の枠の上限に従う）。取得の完了を待って、保存か中継かを選び直す案は、
//! 遅いクライアントがいる間、後続の要求が待たされるため採らなかった。

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::stream::BoxStream;
use futures_util::StreamExt;
use tokio::sync::Notify;

/// 最も速い購読者から、これだけの個数以上遅れた購読者は切り離す（購読者が複数の時）。
///
/// 16 個は、上流の読み取りの単位（数 KiB から数十 KiB）で数百 KiB 程度の猶予で、
/// 一時的な受信の揺らぎ（短い停滞）は吸収し、読み進めない購読者のために他の購読者を
/// 長く待たせない大きさとして選んだ。リングの主記憶は、この個数と
/// [`RELAY_MAX_LAG_BYTES`] のどちらかで頭打ちになる。
pub(crate) const RELAY_MAX_LAG_CHUNKS: usize = 16;

/// 1 つのチャンクが大きい時のために、遅れを量でも数える（これ以上遅れたら切り離す）。
pub(crate) const RELAY_MAX_LAG_BYTES: u64 = 1024 * 1024;

type ChunkStream = BoxStream<'static, io::Result<Bytes>>;

/// 上流の読み取りの結末。購読者は、リングに残る内容を全て受け取った後でこれを見る。
enum End {
    Done,
    Failed(io::ErrorKind, String),
}

struct State {
    /// `ring[0]` の通し番号。
    base: u64,
    ring: VecDeque<Bytes>,
    /// 切り離されていない購読者の、次に読む通し番号。
    live: HashMap<u64, u64>,
    /// 切り離されたが、まだそのことを（エラーとして）受け取っていない購読者。
    detached: HashSet<u64>,
    next_id: u64,
    end: Option<End>,
}

impl State {
    fn head(&self) -> u64 {
        self.base + self.ring.len() as u64
    }

    fn min_cursor(&self) -> Option<u64> {
        self.live.values().min().copied()
    }

    fn max_cursor(&self) -> Option<u64> {
        self.live.values().max().copied()
    }

    /// 通し番号 `from` から `to` の手前までが、遅れの上限に達しているか。
    fn exceeds(&self, from: u64, to: u64) -> bool {
        self.exceeds_fraction(from, to, 1)
    }

    /// 遅れの上限の `1 / divisor` に達しているか。
    fn exceeds_fraction(&self, from: u64, to: u64, divisor: u64) -> bool {
        if to <= from {
            return false;
        }
        if to - from >= (RELAY_MAX_LAG_CHUNKS as u64 / divisor).max(1) {
            return true;
        }
        let start = (from - self.base) as usize;
        let end = (to - self.base) as usize;
        let bytes: u64 = self
            .ring
            .range(start..end)
            .map(|chunk| chunk.len() as u64)
            .sum();
        bytes >= RELAY_MAX_LAG_BYTES / divisor
    }

    /// pump が、もう 1 つ読み進めてよいか（最も遅い購読者との差が上限に達していない）。
    fn has_room(&self) -> bool {
        match self.min_cursor() {
            Some(min) => !self.exceeds(min, self.head()),
            None => false,
        }
    }

    /// 全ての購読者が読み終えた先頭を捨てる。ただし、先頭の（遅れの上限までの）部分は、
    /// 後から加わる購読者が受け取れるように、読み終えた後も残す（`RelayFlight::join`）。
    /// 残す量は遅れの上限と同じで、リングの大きさは、その 2 倍までで頭打ちになる。
    fn trim(&mut self) {
        let Some(min) = self.min_cursor() else {
            return;
        };
        if self.base == 0 && !self.exceeds(0, self.head()) {
            return;
        }
        while self.base < min {
            self.ring.pop_front();
            self.base += 1;
        }
    }

    /// 購読者が複数なら、最も速い購読者から遅れすぎた購読者を切り離す。切り離したら true。
    /// 上流を読み終えた後は、リングが増えないので切り離さない。
    fn detach_laggards(&mut self) -> bool {
        if self.end.is_some() || self.live.len() < 2 {
            return false;
        }
        let max = self.max_cursor().expect("購読者がいる");
        let lagging: Vec<u64> = self
            .live
            .iter()
            .filter(|(_, cursor)| self.exceeds(**cursor, max))
            .map(|(id, _)| *id)
            .collect();
        for id in &lagging {
            self.live.remove(id);
            self.detached.insert(*id);
        }
        !lagging.is_empty()
    }
}

/// 1 つのダイジェストの、上流から 1 本で読んで複数のクライアントへ配る取得。
pub(crate) struct RelayFlight {
    state: Mutex<State>,
    /// 内容・結末・切り離しがあったことを購読者へ知らせる。
    data: Notify,
    /// 購読者の進み・離脱があったことを pump へ知らせる（許可を 1 つ溜められる）。
    space: Notify,
    content_length: Option<u64>,
    /// 登録先と鍵。上流を読み終えた後も、購読者がいて先頭を残している間は、後から
    /// 加わる要求のために登録を残し、最後の購読者が離れた時に外す。
    flights: RelayFlights,
    digest: String,
}

/// ダイジェストごとの、実行中の中継の取得。
pub(crate) type RelayFlights = Arc<Mutex<HashMap<String, Arc<RelayFlight>>>>;

impl RelayFlight {
    /// `stream` を読む pump を始め、最初の購読者の本文を返す。`slot`（取得の枠）は、
    /// 上流の取得が終わる（または購読者が全員いなくなって取得をやめる）まで pump が持つ。
    ///
    /// 登録した取得を、同じダイジェストの後続の要求が見つけられるように、`flights` へ入れる。
    /// pump は、その登録を呼び出し側が戻した後に始める（登録を見て待っていた要求が、
    /// 先に加われるように）ため、`start` は先に取得を登録するだけで、読み始めるのは
    /// 戻り値の [`PumpStart::run`] を呼んだ時。
    pub(crate) fn start<P: Send + 'static>(
        flights: &RelayFlights,
        digest: &str,
        content_length: Option<u64>,
        stream: ChunkStream,
        slot: P,
    ) -> (ChunkStream, PumpStart<P>) {
        let flight = Arc::new(RelayFlight {
            state: Mutex::new(State {
                base: 0,
                ring: VecDeque::new(),
                live: HashMap::new(),
                detached: HashSet::new(),
                next_id: 0,
                end: None,
            }),
            data: Notify::new(),
            space: Notify::new(),
            content_length,
            flights: Arc::clone(flights),
            digest: digest.to_string(),
        });
        let first = flight
            .subscribe_inner(true)
            .expect("最初の購読者は必ず加われる");
        flights
            .lock()
            .unwrap()
            .insert(digest.to_string(), Arc::clone(&flight));
        let start = PumpStart {
            flight,
            stream,
            slot,
        };
        (first, start)
    }

    /// 実行中の取得があり、取得の先頭から受け取れる（モジュールの説明を参照）なら、その購読者として加わる。
    /// 戻り値は、上流が示した長さと本文。
    pub(crate) fn join(flights: &RelayFlights, digest: &str) -> Option<(Option<u64>, ChunkStream)> {
        let flight = flights.lock().unwrap().get(digest).cloned()?;
        let body = flight.subscribe_inner(false)?;
        Some((flight.content_length, body))
    }

    fn subscribe_inner(self: &Arc<Self>, first: bool) -> Option<ChunkStream> {
        let id = {
            let mut st = self.state.lock().unwrap();
            if !first {
                // 離脱で空になった取得は、pump がやめる途中かもしれない。
                // 先頭を捨て始めた取得には、捨てた分を受け取り直せないので加われない。
                // 加われても、最も速い購読者に遅れの上限の半分以上離されていると、
                // 受け取り始める前に切り離されかねないので、その場合も加えない。
                let max = st.max_cursor();
                let headroom = max.is_none_or(|max| !st.exceeds_fraction(0, max, 2));
                if st.live.is_empty() || st.base != 0 || !headroom {
                    return None;
                }
            }
            let id = st.next_id;
            st.next_id += 1;
            st.live.insert(id, 0);
            id
        };
        let subscriber = Subscriber {
            flight: Arc::clone(self),
            id,
            finished: false,
        };
        Some(
            futures_util::stream::unfold(subscriber, |mut subscriber| async move {
                let item = subscriber.next_item().await?;
                Some((item, subscriber))
            })
            .boxed(),
        )
    }
}

/// 購読者 1 つ分の読み位置。破棄された（クライアントが受信を終えた、または切った）時に、
/// 自分の分を取り除いて pump へ知らせる。
struct Subscriber {
    flight: Arc<RelayFlight>,
    id: u64,
    finished: bool,
}

enum Step {
    Item(Option<io::Result<Bytes>>),
    Wait,
}

impl Subscriber {
    fn step(&mut self) -> Step {
        let mut st = self.flight.state.lock().unwrap();
        if st.detached.remove(&self.id) {
            self.finished = true;
            return Step::Item(Some(Err(io::Error::other(
                "中継の受信が他のクライアントより遅れたため、この転送を打ち切った",
            ))));
        }
        let cursor = *st.live.get(&self.id).expect("切り離されていない購読者");
        if cursor < st.head() {
            let chunk = st.ring[(cursor - st.base) as usize].clone();
            st.live.insert(self.id, cursor + 1);
            let detached = st.detach_laggards();
            st.trim();
            drop(st);
            // 先頭が進んだので、pump が読み進められるかもしれない。
            self.flight.space.notify_one();
            if detached {
                self.flight.data.notify_waiters();
            }
            return Step::Item(Some(Ok(chunk)));
        }
        match &st.end {
            Some(End::Done) => {
                self.finished = true;
                Step::Item(None)
            }
            Some(End::Failed(kind, message)) => {
                self.finished = true;
                Step::Item(Some(Err(io::Error::new(*kind, message.clone()))))
            }
            None => Step::Wait,
        }
    }

    async fn next_item(&mut self) -> Option<io::Result<Bytes>> {
        if self.finished {
            return None;
        }
        loop {
            // 通知を先に登録してから状態を見る。見た後に来た通知を取りこぼさないため。
            let flight = Arc::clone(&self.flight);
            let notified = flight.data.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.step() {
                Step::Item(item) => return item,
                Step::Wait => notified.await,
            }
        }
    }
}

impl Drop for Subscriber {
    fn drop(&mut self) {
        {
            let mut st = self.flight.state.lock().unwrap();
            st.live.remove(&self.id);
            st.detached.remove(&self.id);
            st.trim();
        }
        // 先頭が進んだ、または全員いなくなった。pump は、どちらでも状態を見直す。
        self.flight.space.notify_one();
        self.flight.unregister_if_unused();
    }
}

/// 始める前の pump。登録を済ませた後に、呼び出し側が [`PumpStart::run`] で始める。
pub(crate) struct PumpStart<P> {
    flight: Arc<RelayFlight>,
    stream: ChunkStream,
    slot: P,
}

impl<P: Send + 'static> PumpStart<P> {
    /// 上流を読む作業を始める。購読者が全員いなくなれば、上流の取得をやめて枠を手放す。
    pub(crate) fn run(self) {
        tokio::spawn(self.pump());
    }

    async fn pump(self) {
        let PumpStart {
            flight,
            mut stream,
            slot,
        } = self;
        // どう終わっても（購読者がいなくなった、パニックした、を含め）、結末を確定して
        // 登録を外し、待っている購読者を起こす。結末が無いまま終わると、購読者が待ち続ける。
        let _finish = PumpFinish {
            flight: Arc::clone(&flight),
        };
        let _slot = slot;
        loop {
            // 最も遅い購読者が追いつくまで、上流を読み進めない。
            loop {
                {
                    let st = flight.state.lock().unwrap();
                    if st.live.is_empty() {
                        return;
                    }
                    if st.has_room() {
                        break;
                    }
                }
                flight.space.notified().await;
            }
            let item = loop {
                tokio::select! {
                    item = stream.next() => break item,
                    _ = flight.space.notified() => {
                        if flight.state.lock().unwrap().live.is_empty() {
                            return;
                        }
                    }
                }
            };
            match item {
                Some(Ok(chunk)) if chunk.is_empty() => {}
                Some(Ok(chunk)) => {
                    flight.state.lock().unwrap().ring.push_back(chunk);
                    flight.data.notify_waiters();
                }
                Some(Err(err)) => {
                    flight.finish(End::Failed(err.kind(), err.to_string()));
                    return;
                }
                None => {
                    flight.finish(End::Done);
                    return;
                }
            }
        }
    }
}

impl RelayFlight {
    fn finish(&self, end: End) {
        let mut st = self.state.lock().unwrap();
        if st.end.is_none() {
            st.end = Some(end);
        }
        drop(st);
        self.data.notify_waiters();
    }
}

struct PumpFinish {
    flight: Arc<RelayFlight>,
}

impl Drop for PumpFinish {
    fn drop(&mut self) {
        // 購読者が残っているのに結末が無い（パニック）時は、失敗として終わらせる。
        // 全員いなくなって終わった時は、誰も見ないので害は無い。
        self.flight.finish(End::Failed(
            io::ErrorKind::Other,
            "中継の取得が途中で終了した".to_string(),
        ));
        self.flight.unregister_if_unused();
    }
}

impl RelayFlight {
    /// 購読者がいなければ、後から加わる要求の登録先から外す。
    fn unregister_if_unused(self: &Arc<Self>) {
        if !self.state.lock().unwrap().live.is_empty() {
            return;
        }
        let mut map = self.flights.lock().unwrap();
        if map
            .get(&self.digest)
            .is_some_and(|current| Arc::ptr_eq(current, self))
        {
            map.remove(&self.digest);
        }
    }
}
