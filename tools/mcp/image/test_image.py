import base64
import gzip
import http.server
import io
import json
import struct
import sys
import tarfile
import threading
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import image  # noqa: E402


def elf(*kinds, machine=62):
    """A made-up program header table: enough for the check, nothing that could run."""
    head = bytearray(64)
    head[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", head, 18, machine)
    struct.pack_into("<Q", head, 32, 64)
    struct.pack_into("<HH", head, 54, 56, len(kinds))
    return bytes(head) + b"".join(struct.pack("<I", k) + bytes(52) for k in kinds)


STATIC = elf(1, 2)


class Fake(http.server.BaseHTTPRequestHandler):
    """A registry that wants the same token exchange as the real ones, and keeps what it is given."""

    def log_message(self, *args):
        pass

    def answer(self, status, headers=(), body=b""):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_one(self):
        server = self.server
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urllib.parse.urlsplit(self.path)
        given = self.headers.get("Authorization", "")
        server.seen.append((self.command, url.path, given.split(" ")[0]))
        if url.path == "/v2/token":
            right = "Basic " + base64.b64encode(b"oauth2accesstoken:" + server.token.encode()).decode()
            return self.answer(200, body=b'{"token": "short-lived"}') if given == right else self.answer(403)
        if server.token and given != "Bearer short-lived":
            realm = server.realm or "http://%s/v2/token" % self.headers["Host"]
            return self.answer(401, [("WWW-Authenticate", 'Bearer realm="%s",service="fake"' % realm)])
        parts = url.path.split("/blobs/")
        if self.command == "HEAD":
            return self.answer(200 if parts[1] in server.blobs else 404)
        if self.command == "POST":
            return self.answer(202, [("Location", server.elsewhere or "/upload/blobs/1?state=a")])
        if url.path.startswith("/upload/"):
            wanted = urllib.parse.parse_qs(url.query)["digest"][0]
            if image.digest(body) != wanted:
                return self.answer(400, body=b"digest mismatch")
            server.blobs[wanted] = body
            return self.answer(201)
        server.manifests[url.path] = (self.headers["Content-Type"], body)
        return self.answer(201)

    do_GET = do_HEAD = do_POST = do_PUT = handle_one


class Image(unittest.TestCase):
    def test_only_a_static_linux_program_is_taken(self):
        self.assertTrue(image.is_static(STATIC))
        for bad in (elf(1, 3), elf(1, machine=183), elf(), b"#!/bin/sh\n", b"", STATIC[:70]):
            self.assertFalse(image.is_static(bad), bad[:20])
            with self.assertRaises(ValueError):
                image.build(bad, b"{}")

    def test_the_image_holds_the_two_files_and_no_more(self):
        manifest, config, layer = image.build(STATIC, b'{"libraries":[]}')
        tar = tarfile.open(fileobj=io.BytesIO(gzip.decompress(layer)))
        self.assertEqual([(m.name, m.mode, m.uid, m.mtime) for m in tar.getmembers()],
                         [("mcp.json", 0o444, 0, 0), ("mcp_server", 0o555, 0, 0)])
        self.assertEqual(tar.extractfile("mcp_server").read(), STATIC)
        told = json.loads(config)
        self.assertEqual(told["config"]["Entrypoint"], ["/mcp_server", "serve", "/mcp.json"])
        self.assertNotEqual(told["config"]["User"].split(":")[0], "0")
        self.assertEqual(told["rootfs"]["diff_ids"], [image.digest(gzip.decompress(layer))])
        named = json.loads(manifest)
        self.assertEqual(named["config"]["digest"], image.digest(config))
        self.assertEqual([(l["digest"], l["size"]) for l in named["layers"]], [(image.digest(layer), len(layer))])
        self.assertEqual(image.build(STATIC, b'{"libraries":[]}'), (manifest, config, layer))


class Push(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        self.server.token, self.server.realm, self.server.elsewhere = "secret-token", "", ""
        self.server.blobs, self.server.manifests, self.server.seen = {}, {}, []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.host = "127.0.0.1:%d" % self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def push(self, token="secret-token"):
        return image.Registry(self.host, "p/r/server", token, "http").push(STATIC, b"{}")

    def test_everything_named_by_the_manifest_arrives(self):
        found = self.push()
        kind, manifest = self.server.manifests["/v2/p/r/server/manifests/deploy"]
        self.assertEqual((kind, image.digest(manifest)), (image.MANIFEST_TYPE, found))
        named = json.loads(manifest)
        self.assertEqual({named["config"]["digest"], named["layers"][0]["digest"]}, set(self.server.blobs))
        # The token itself goes only to the login, never beside an upload.
        self.assertEqual({path for _, path, how in self.server.seen if how == "Basic"}, {"/v2/token"})

    def test_what_is_there_already_is_not_sent_again(self):
        self.push()
        del self.server.seen[:]
        self.push()
        self.assertEqual([c for c, _, _ in self.server.seen if c == "POST"], [])

    def test_a_wrong_token_pushes_nothing(self):
        with self.assertRaises(RuntimeError):
            self.push("wrong")
        self.assertEqual((self.server.blobs, self.server.manifests), ({}, {}))

    def test_the_token_goes_to_no_other_address(self):
        for field in ("realm", "elsewhere"):
            self.server.realm = self.server.elsewhere = ""
            setattr(self.server, field, "http://localhost:%d/v2/token" % self.server.server_port)
            with self.assertRaisesRegex(RuntimeError, "another address"):
                self.push()


if __name__ == "__main__":
    unittest.main()
