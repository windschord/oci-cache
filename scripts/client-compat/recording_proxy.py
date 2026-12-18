#!/usr/bin/env python3
"""oci-cache の前段に置く、要求と応答のヘッダを記録するだけの中継（観測用）。

oci-cache は要求ログを出さないため、実クライアント（Docker / containerd）が
実際に何を送ってきたか（`?ns=`、`Range`、`Accept`）と、何を受け取ったか
（`Docker-Content-Digest`）は、本システムの外側でしか見えない。そのためこの
中継を挟み、1要求1行の JSON Lines で記録する。本文は記録しない。

使い方: recording_proxy.py <待ち受けポート> <転送先ポート> <記録ファイル>
標準ライブラリだけで動く。テスト用の小さなイメージを流す用途に限り、
本番の経路には置かない。
"""
import http.client
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LISTEN, UPSTREAM, LOG = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
LOCK = threading.Lock()
# 記録対象のヘッダ。認証系は残さない
REQ_KEYS = ("range", "accept", "user-agent", "if-none-match")
RES_KEYS = ("docker-content-digest", "content-range", "content-length",
            "content-type", "accept-ranges")
HOP = {"connection", "keep-alive", "transfer-encoding", "te", "upgrade",
       "proxy-authorization", "proxy-authenticate", "trailer"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _record_headers(self, name):
        # 同名ヘッダが複数あれば順序を保ったまま ", " でつなぐ
        values = self.headers.get_all(name) or []
        return ", ".join(values)

    def _proxy(self):
        started = time.time()
        status, res_headers = 502, {}
        sent = False  # 応答ヘッダをクライアントへ送り始めたか
        conn = http.client.HTTPConnection("127.0.0.1", UPSTREAM, timeout=120)
        try:
            # 本文付きの要求は転送しない。本システムに書き込み系は無い（REQ-0031）
            if (int(self.headers.get("Content-Length") or 0) > 0
                    or self.headers.get("Transfer-Encoding")):
                status = 405
                self.send_response(405)
                self.send_header("Allow", "GET, HEAD")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.close_connection = True
                self.end_headers()
                sent = True
                return
            # 重複ヘッダを潰さないよう、受け取った行を順に送る
            conn.putrequest(self.command, self.path, skip_host=True,
                            skip_accept_encoding=True)
            for k, v in self.headers.items():
                if k.lower() not in HOP:
                    conn.putheader(k, v)
            conn.endheaders()
            res = conn.getresponse()
            status = res.status
            res_headers = {k.lower(): v for k, v in res.getheaders()}
            self.send_response(status)
            sent = True
            for k, v in res.getheaders():
                if k.lower() not in HOP:
                    self.send_header(k, v)
            # 長さが分からない応答は接続を閉じて終端を伝える
            if "content-length" not in res_headers:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if self.command != "HEAD":
                while True:
                    chunk = res.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except Exception as err:  # 観測用なので落とさず記録に残す
            if sent:
                # 応答の途中で壊れた。新しい応答は書けないので接続を閉じるだけ
                self.close_connection = True
            else:
                status = 502
                self.send_error(502, str(err))
        finally:
            conn.close()
            parts = urlsplit(self.path)
            entry = {
                "t": round(started, 3),
                "method": self.command,
                "path": parts.path,
                "ns": (parse_qs(parts.query).get("ns") or [""])[0],
                "status": status,
                "req": {k: self._record_headers(k) for k in REQ_KEYS if self.headers.get(k)},
                "res": {k: res_headers[k] for k in RES_KEYS if k in res_headers},
            }
            with LOCK, open(LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = _proxy


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", LISTEN), Handler).serve_forever()
