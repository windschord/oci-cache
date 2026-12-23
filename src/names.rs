//! リポジトリ参照とタグの形式検証。
//!
//! 取得要求のパスから取り出した文字列は、拒否リストの照合（REQ-0093）に使う
//! のと同じ文字列で、上流への URL の組み立てにも使われる。URL の組み立て
//! （`url` クレートの解析）は `.` / `..` / `%2e` の区切りの畳み込み、`\` の
//! `/` への読み替え、タブ・改行の除去を行うため、文字列のまま照合すると、
//! 照合では別物なのに上流では拒否したリポジトリ（やタグ）を指す書き方が
//! できてしまう。OCI Distribution Specification の文法に合わない参照は、
//! 照合や上流への問い合わせより前に退ける。文法が許す文字だけを通すので、
//! 畳み込みや読み替えの対象になる文字は残らない。

/// OCI Distribution Specification の `<name>` の最大長。
pub const MAX_REPOSITORY_LEN: usize = 255;
/// OCI Distribution Specification の `<reference>`（タグ）の最大長。
pub const MAX_TAG_LEN: usize = 128;

/// リポジトリ参照が `<name>` の文法に合うか。`/` で区切った各要素が
/// `[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*` に合うこと。
pub fn is_valid_repository_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_REPOSITORY_LEN
        && name.split('/').all(is_valid_name_component)
}

fn is_valid_name_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let mut i = 0;
    loop {
        // 英数字が 1 文字以上
        let start = i;
        while i < bytes.len() && is_alnum(bytes[i]) {
            i += 1;
        }
        if i == start {
            return false;
        }
        if i == bytes.len() {
            return true;
        }
        // 区切り: `.` / `_` / `__` / `-` が 1 つ以上。区切りの後には英数字が要る
        match bytes[i] {
            b'.' => i += 1,
            b'_' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'_' {
                    i += 1;
                }
            }
            b'-' => {
                while i < bytes.len() && bytes[i] == b'-' {
                    i += 1;
                }
            }
            _ => return false,
        }
    }
}

/// ダイジェストが正規形か。`sha256:` + 小文字 16 進 64 桁、または `sha512:` + 小文字
/// 16 進 128 桁（OCI Image Specification が定める 2 つのアルゴリズム）。
///
/// 取得の経路（保存先のパスの組み立て）は、これ以外の書き方（大文字の 16 進、
/// 長さの違い、他のアルゴリズム名）も通してしまう。拒否リストの照合は文字列の
/// 完全一致なので、同じ内容を指す別の書き方（大文字の 16 進など）で照合を
/// すり抜けられないよう、取得と拒否の両方で、この正規形だけを受け付ける。
pub fn is_valid_digest(digest: &str) -> bool {
    let is_lower_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    match digest.split_once(':') {
        Some(("sha256", hex)) => hex.len() == 64 && hex.bytes().all(is_lower_hex),
        Some(("sha512", hex)) => hex.len() == 128 && hex.bytes().all(is_lower_hex),
        _ => false,
    }
}

/// タグが `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}` に合うか。
pub fn is_valid_tag(tag: &str) -> bool {
    let mut chars = tag.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && tag.len() <= MAX_TAG_LEN
}

/// 内容から計算したダイジェストが `digest` と一致するか。扱えないアルゴリズムは
/// 不一致とする。
pub(crate) fn digest_matches(digest: &str, content: &[u8]) -> bool {
    use sha2::Digest;
    match digest.split_once(':') {
        Some(("sha256", hex_part)) => hex::encode(sha2::Sha256::digest(content)) == hex_part,
        Some(("sha512", hex_part)) => hex::encode(sha2::Sha512::digest(content)) == hex_part,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_names_in_the_oci_grammar() {
        for name in [
            "nginx",
            "library/nginx",
            "a/b/c",
            "my-org/my_repo.name",
            "a__b/c--d",
            "a.b/c",
            "0/1",
            &"a".repeat(255),
        ] {
            assert!(is_valid_repository_name(name), "{name}");
        }
    }

    #[test]
    fn rejects_names_that_url_parsing_would_rewrite_or_that_break_the_grammar() {
        for name in [
            "",
            ".",
            "..",
            "library/./nginx",
            "x/../nginx",
            "library//nginx",
            "/library",
            "library/",
            "library\\nginx",
            "library/ng\tinx",
            "library/ng\ninx",
            "library/ng inx",
            "Library/Nginx",
            "a/-b",
            "a/b-",
            "a/_b",
            "a/b___c",
            "a/b..c",
            "a/b.-c",
            "a%2fb",
            "a:b",
            &"a".repeat(256),
        ] {
            assert!(!is_valid_repository_name(name), "{name:?}");
        }
    }

    #[test]
    fn digest_canonical_forms() {
        let sha256 = format!("sha256:{}", "a1".repeat(32));
        let sha512 = format!("sha512:{}", "0f".repeat(64));
        assert!(is_valid_digest(&sha256));
        assert!(is_valid_digest(&sha512));
        for bad in [
            "",
            "sha256:",
            "sha256:ABC",
            &format!("sha256:{}", "A1".repeat(32)),
            &format!("sha256:{}", "a".repeat(63)),
            &format!("sha256:{}", "a".repeat(65)),
            &format!("sha512:{}", "a".repeat(64)),
            &format!("sha384:{}", "a".repeat(96)),
            &format!("blake3:{}", "a".repeat(64)),
            &format!("SHA256:{}", "a".repeat(64)),
            &"a".repeat(64),
            &format!("{sha256}\n"),
            &format!("sha256:{}g", "a".repeat(63)),
        ] {
            assert!(!is_valid_digest(bad), "{bad:?}");
        }
    }

    #[test]
    fn tag_grammar() {
        for tag in ["latest", "1.27", "v1.2.3-rc_1", "_x", &"a".repeat(128)] {
            assert!(is_valid_tag(tag), "{tag}");
        }
        for tag in [
            "",
            ".",
            "..",
            "-x",
            ".x",
            "a b",
            "a\tb",
            "a\nb",
            "a/b",
            "a:b",
            "a\\b",
            &"a".repeat(129),
        ] {
            assert!(!is_valid_tag(tag), "{tag:?}");
        }
    }
}
