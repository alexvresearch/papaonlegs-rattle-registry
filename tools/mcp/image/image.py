"""The server's container image, made from the built program and its data alone, and put into a registry.

The program is statically linked, so the image holds those two files and nothing else: no base image and no Docker.

    python3 image.py push PROGRAM DATA HOST/PROJECT/REPOSITORY/NAME

The registry's token is read from REGISTRY_TOKEN (unset for a registry without login). Prints the image by digest.
"""

import base64
import gzip
import hashlib
import io
import json
import os
import re
import struct
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request

MANIFEST_TYPE = "application/vnd.docker.distribution.manifest.v2+json"
CONFIG_TYPE = "application/vnd.docker.container.image.v1+json"
LAYER_TYPE = "application/vnd.docker.image.rootfs.diff.tar.gzip"
TAG = "deploy"


def is_static(program):
    """Whether this is a Linux x86-64 program that needs no loader, and so no file besides itself."""
    if program[:6] != b"\x7fELF\x02\x01" or len(program) < 64 or struct.unpack_from("<H", program, 18)[0] != 62:
        return False
    offset = struct.unpack_from("<Q", program, 32)[0]
    size, count = struct.unpack_from("<HH", program, 54)
    if count == 0 or size < 4 or offset + size * count > len(program):
        return False
    return all(struct.unpack_from("<I", program, offset + n * size)[0] != 3 for n in range(count))  # 3: PT_INTERP


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def build(program, data):
    """The manifest and the two blobs it names. The same input gives the same bytes."""
    if not is_static(program):
        raise ValueError("the program isn't a statically linked Linux x86-64 program")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, content, mode in (("mcp.json", data, 0o444), ("mcp_server", program, 0o555)):
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(content), mode
            tar.addfile(entry, io.BytesIO(content))
    layer = gzip.compress(raw.getvalue(), 9, mtime=0)
    config = compact({
        "architecture": "amd64",
        "os": "linux",
        "config": {"Entrypoint": ["/mcp_server", "serve", "/mcp.json"], "User": "65532:65532"},
        "rootfs": {"type": "layers", "diff_ids": [digest(raw.getvalue())]},
    })
    manifest = compact({
        "schemaVersion": 2,
        "mediaType": MANIFEST_TYPE,
        "config": {"mediaType": CONFIG_TYPE, "size": len(config), "digest": digest(config)},
        "layers": [{"mediaType": LAYER_TYPE, "size": len(layer), "digest": digest(layer)}],
    })
    return manifest, config, layer


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # Following one would send the token wherever it points.
    def redirect_request(self, *args):
        return None


class Registry:
    def __init__(self, host, name, token, scheme="https"):
        self.root, self.name, self.token = scheme + "://" + host, name, token
        self.bearer = None
        self.open = urllib.request.build_opener(_NoRedirect).open

    def _basic(self):
        return "Basic " + base64.b64encode(("oauth2accesstoken:" + self.token).encode()).decode()

    def _send(self, method, url, body, headers):
        request = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with self.open(request, timeout=120) as answer:
                return answer.status, answer.headers, answer.read()
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.headers, error.read(2000)

    def call(self, method, url, body=None, kind=None):
        url = urllib.parse.urljoin(self.root + "/", url)
        if urllib.parse.urlsplit(url)[:2] != urllib.parse.urlsplit(self.root)[:2]:
            raise RuntimeError("the registry points to another address: " + url)
        headers = {"Content-Type": kind} if kind else {}
        if self.bearer:
            headers["Authorization"] = "Bearer " + self.bearer
        status, answered, content = self._send(method, url, body, headers)
        if status == 401 and self.token and not self.bearer:
            self._log_in(answered.get("WWW-Authenticate", ""))
            return self.call(method, url, body, kind)
        return status, answered, content

    def _log_in(self, challenge):
        """The token exchange that Docker does: ask the address in the challenge, with the token as the password."""
        fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = fields.get("realm", "")
        if urllib.parse.urlsplit(realm)[:2] != urllib.parse.urlsplit(self.root)[:2]:
            raise RuntimeError("the registry wants the token at another address: " + realm)
        query = {"scope": "repository:%s:pull,push" % self.name}
        if "service" in fields:
            query["service"] = fields["service"]
        status, _, content = self._send("GET", realm + "?" + urllib.parse.urlencode(query), None,
                                        {"Authorization": self._basic()})
        if status != 200:
            raise RuntimeError("the registry refused the login: %d" % status)
        answer = json.loads(content)
        self.bearer = answer.get("token") or answer["access_token"]

    def expect(self, wanted, method, url, body=None, kind=None):
        status, headers, content = self.call(method, url, body, kind)
        if status != wanted:
            raise RuntimeError("%s %s: %d %s" % (method, url.split("?")[0], status, content.decode("utf-8", "replace")[:500]))
        return headers

    def push(self, program, data):
        manifest, config, layer = build(program, data)
        for blob in (layer, config):
            if self.call("HEAD", "/v2/%s/blobs/%s" % (self.name, digest(blob)))[0] == 200:
                continue
            where = self.expect(202, "POST", "/v2/%s/blobs/uploads/" % self.name, b"")["Location"]
            where += ("&" if "?" in where else "?") + urllib.parse.urlencode({"digest": digest(blob)})
            self.expect(201, "PUT", where, blob, "application/octet-stream")
        self.expect(201, "PUT", "/v2/%s/manifests/%s" % (self.name, TAG), manifest, MANIFEST_TYPE)
        return digest(manifest)


def main(args):
    if len(args) != 4 or args[0] != "push" or "/" not in args[3]:
        sys.exit("usage: image.py push PROGRAM DATA HOST/PROJECT/REPOSITORY/NAME")
    _, program, data, ref = args
    host, name = ref.split("/", 1)
    # Without encryption only to a registry on this machine, as in a trial on a box.
    scheme = "http" if host.split(":")[0] in ("localhost", "127.0.0.1") else "https"
    with open(program, "rb") as a, open(data, "rb") as b:
        found = Registry(host, name, os.environ.get("REGISTRY_TOKEN", ""), scheme).push(a.read(), b.read())
    print("%s@%s" % (ref, found))


if __name__ == "__main__":
    main(sys.argv[1:])
