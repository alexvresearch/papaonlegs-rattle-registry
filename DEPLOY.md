# Deploying the site

The site and the registry are the same thing: `tools/site` writes the HTML
*and* copies `bazel_registry.json` and the whole `modules/` tree into the output,
so one origin serves `--registry=https://rattle.onle.gs` and a page for a human
at the same address. It also writes the front page twice more, in the other two
orders, at `/sort/updated/` and `/sort/name/`, and the daily download numbers at
`/downloads/` and `/downloads.json`.

## Build

```sh
bazel run //tools/site:site -- "$PWD" public [stats.db]
```

The third argument is an IP-free copy of the download-stats database
(`python3 tools/stats/stats.py export-site stats.db`). Without it every module
says "no download data yet". `tools/stats/refresh-site.sh` does the ingest,
export, render (on the build droplet) and deploy in one go; see
`tools/stats/README.md`.

Every module, version, integrity string and download link on the site is read
out of `modules/`. Nothing is retyped, so the site cannot drift from the registry
it describes. Descriptions come from `site/catalog.json`, kept separate so that
`modules/*/metadata.json` stays within the Bazel registry schema. Each
version's capability badges come from `security/capabilities.json`, which the
scan writes and CI checks against the artifacts (see SECURITY.md); a version
missing from it shows as "not scanned".

## Deploy

Firebase Hosting, on the `rattle-registry-261221` GCP project. Free tier: the
whole site is about 240 KB.

```sh
npx firebase-tools deploy --only hosting --project rattle-registry-261221
```

`tools/deploy.sh` also makes `listed.js` at the deploy (`tools/listed/listed.py`, from git's history): when each version
of the last week reached main, for the "listed less than 72 hours ago" mark. The file isn't in the repository, and a
`firebase-tools` deploy doesn't make it.

Firebase Hosting rather than a GCS bucket because a bucket needs a load balancer
to terminate TLS on a custom domain, at around $18/month for the forwarding rule
alone; Hosting gives TLS, a CDN and custom domains at no cost.

## The custom domain

`rattle.onle.gs` is registered with Firebase Hosting on this project. `onle.gs`
is at GoDaddy, so the one DNS record has to be added there:

| Type | Name | Value |
|---|---|---|
| `CNAME` | `rattle` | `rattle-registry-261221.web.app` |

Firebase verifies ownership from that record and then issues the certificate
itself; nothing else is needed. Check progress with:

```sh
curl -sS -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "X-Goog-User-Project: rattle-registry-261221" \
  "https://firebasehosting.googleapis.com/v1beta1/projects/rattle-registry-261221/sites/rattle-registry-261221/customDomains/rattle.onle.gs" \
  | jq '{hostState, ownershipState, requiredDnsUpdates}'
```

`hostState: HOST_ACTIVE` and `ownershipState: OWNERSHIP_ACTIVE` means it is
serving. `rattle-registry-261221.web.app` keeps working either way, so the
registry is never unreachable while DNS propagates.

**`rattle-registry-261221.web.app` is reserved for the registry's own work.**
The download stats exclude every request to it (`tools/stats/README.md`), so
use it, never `rattle.onle.gs`, for the registry's own test and consumer
builds (`--registry=https://rattle-registry-261221.web.app`; Bazel's user agent
cannot be set) and for checks after a deploy (`curl -A rattle-registry-deploy/1
https://rattle-registry-261221.web.app/...`, or `rattle-registry-ops/1` for a
manual or agent check). Real consumers are pointed at `https://rattle.onle.gs`
only. The repository's own `.bazelrc` resolves through raw.githubusercontent.com
and must stay that way.

**When the domain changes, two things must change with it:** the
`--registry=` line in `site/templates/index.html` and `REGISTRY=` at the top of
`site/install.sh`. Nothing else hardcodes the host.

## What the headers do

`firebase.json` sets the content types Bazel needs — `application/json` for the
two JSON files and `text/plain` for `MODULE.bazel`, which is Starlark and not
JSON even though nothing currently checks. It also sets a strict
Content-Security-Policy: the site loads no fonts, no analytics and no CDN
scripts, so `default-src 'none'` holds and the single inline script (the one that
applies the theme before first paint) is allowed by hash rather than by
`'unsafe-inline'`. Adding a tracker later would break visibly rather than ship
quietly.

If you edit that inline script, the hash changes and the page's JavaScript stops
running. Recompute it:

```sh
python3 - <<'PY'
import re, hashlib, base64
s = open("site/templates/index.html").read()
body = re.search(r'<script>(.*?)</script>', s, re.S).group(1)
print("sha256-" + base64.b64encode(hashlib.sha256(body.encode()).digest()).decode())
PY
```

and update `script-src` in `firebase.json`. All three templates share one
inline script deliberately, so there is one hash to keep in step rather than
three.
