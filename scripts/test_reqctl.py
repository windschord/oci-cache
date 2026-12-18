"""reqctl.py の server-test 判定（server_routed_tests）の回帰テスト（Issue #20）.

実行: python3 scripts/test_reqctl.py
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location("reqctl", Path(__file__).with_name("reqctl.py"))
reqctl = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(reqctl)

SAMPLE = r'''
fn helper() -> u32 { 1 }
fn make_app() { let a = build_router_shared(x); }
fn comment_only() {
    // build_router(state) は使わない
    let s = "build_router(";
}
fn raw_string_with_brace() {
    let json = r#"{
}"#;
    let app = build_router(state);
}
fn via_helper() { make_app(); }
fn via_comment_helper() { /* make_app() */ }
fn admin_only() { let a = build_admin_router(s); }
fn admin_with_sources() { let a = build_admin_router_with_sources(s, t, v); }
fn lifetime<'a>(x: &'a str) { let c = '}'; let d = '\n'; }
mod t {
    pub(crate) async fn nested() { build_router(s); }
}
fn after_oneliner() {}
fn similar_name() { build_router_for_test(); }
'''

EXPECTED = {
    "helper": False,                  # 1 行で閉じる関数が次の関数を取り込まない
    "make_app": True,
    "comment_only": False,            # コメントと文字列は呼び出しに数えない
    "raw_string_with_brace": True,    # raw 文字列内の `}` で本体を打ち切らない
    "via_helper": True,               # 補助関数経由
    "via_comment_helper": False,      # コメント中の補助関数呼び出しは数えない
    "admin_only": True,               # 管理用の待ち受けも経路に数える
    "admin_with_sources": True,       # 送信元の許可範囲つきの管理用ルータも数える
    "lifetime": False,                # ライフタイムと文字リテラル `'}'` を取り違えない
    "nested": True,                   # 字下げされた pub(crate) async fn
    "after_oneliner": False,
    "similar_name": False,            # 名前の一部が似ているだけの関数は数えない
}


class ServerRoutedTests(unittest.TestCase):
    def test_server_routed_tests(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sample.rs"
            path.write_text(SAMPLE, encoding="utf-8")
            routed = reqctl.server_routed_tests(path)
        for name, expected in EXPECTED.items():
            with self.subTest(fn=name):
                self.assertEqual(routed.get(name), expected)


if __name__ == "__main__":
    unittest.main()
