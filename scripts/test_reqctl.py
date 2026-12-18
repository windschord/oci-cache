"""reqctl.py の server-test 判定（server_routed_tests）と e2e 検証の回帰テスト（Issue #20）.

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


E2E_SAMPLE = r'''
const { test, expect } = require("@playwright/test");
test("日本語の題名", async ({ page }) => {});
test.describe("まとまり", () => {
  test('単引用符の題名', async () => {});
  test.only(`バッククォートの題名`, async () => {});
});
// test("コメント内の題名", ...)
test.skip("skip の題名", async () => {});
test.fixme("fixme の題名", async () => {});
test.step("step の題名", async () => {});
test.describe.skip("skip まとまり", () => {});
const m1 = /a/.test("正規表現のメソッド題名", 1);
const m2 = obj.test("メソッド題名", 1);
test(`補間 ${x} の題名`, async () => {});
test("連結" + "題名", async () => {});
test("引用符 \"入り\" の題名", async () => {});
test(
  "改行後の題名" ,
  async () => {});
'''


def _registry(verification: list[dict], rtype: str = "functional"):
    reg = reqctl.Registry()
    reg.stories["US-001"] = {"id": "US-001", "status": "active"}
    reg.requirements["REQ-0001"] = {
        "id": "REQ-0001", "status": "active", "type": rtype,
        "title": "t", "statement": "s", "priority": "must",
        "verification": verification, "stories": ["US-001"],
    }
    return reg


class E2eKindTests(unittest.TestCase):
    def _validate(self, ref: str, kind: str = "e2e") -> list[dict]:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "e2e" / "tests").mkdir(parents=True)
            (root / "e2e" / "tests" / "a.spec.js").write_text(E2E_SAMPLE, encoding="utf-8")
            reg = _registry([{"kind": kind, "ref": ref}])
            return reqctl.check_coverage(reg, True, root)

    def _codes(self, ref: str) -> list[str]:
        return [f["code"] for f in self._validate(ref)]

    def test_valid_refs_pass(self) -> None:
        for title in ("日本語の題名", "単引用符の題名", "バッククォートの題名"):
            with self.subTest(title=title):
                self.assertEqual(self._codes(f"e2e/tests/a.spec.js::{title}"), [])

    def test_missing_file_is_an_error(self) -> None:
        self.assertEqual(self._codes("e2e/tests/none.spec.js::日本語の題名"), ["E-E2E-NOT-FOUND"])

    def test_missing_title_is_an_error(self) -> None:
        for ref in ("e2e/tests/a.spec.js::存在しない題名",
                    "e2e/tests/a.spec.js::まとまり",          # describe の題名は指せない
                    "e2e/tests/a.spec.js::コメント内の題名",  # コメントは数えない
                    "e2e/tests/a.spec.js"):                  # 題名の無い ref
            with self.subTest(ref=ref):
                self.assertEqual(self._codes(ref), ["E-E2E-NOT-FOUND"])

    def test_only_is_counted_and_escaped_quote_matches(self) -> None:
        for title in ('引用符 "入り" の題名', "改行後の題名"):
            with self.subTest(title=title):
                self.assertEqual(self._codes(f"e2e/tests/a.spec.js::{title}"), [])
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "b.spec.js"
            path.write_text('test.only("only の題名", () => {});', encoding="utf-8")
            self.assertEqual(reqctl.e2e_test_titles(path), {"only の題名"})

    def test_uncountable_calls_are_not_titles(self) -> None:
        for title in ("skip の題名", "fixme の題名", "step の題名", "skip まとまり",
                      "正規表現のメソッド題名", "メソッド題名",
                      "補間 ${x} の題名", "連結", "連結題名"):
            with self.subTest(title=title):
                self.assertEqual(self._codes(f"e2e/tests/a.spec.js::{title}"), ["E-E2E-NOT-FOUND"])

    def test_e2e_counts_as_server_routed_in_traceability(self) -> None:
        self.assertTrue(reqctl._has_server_test(_registry([{"kind": "e2e", "ref": "x::y"}]).requirements["REQ-0001"]))
        self.assertFalse(reqctl._has_server_test(_registry([{"kind": "test", "ref": "x::y"}]).requirements["REQ-0001"]))
        reg = _registry([{"kind": "e2e", "ref": "e2e/tests/a.spec.js::日本語の題名"}])
        md = reqctl.gen_traceability(reg)
        self.assertIn("ブラウザ操作の検証（e2e）がある有効要求: 1/1", md)
        self.assertNotIn("REQ-0001: t", md)  # サーバ経由の検証がない一覧に載らない

    def test_e2e_is_an_accepted_kind(self) -> None:
        self.assertIn("e2e", reqctl.VERIFY_KINDS)


if __name__ == "__main__":
    unittest.main()
