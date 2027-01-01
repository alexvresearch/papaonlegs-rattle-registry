"""Takes the MCP server's public access away when it costs more than a mark.

It only ever takes away: giving the access back is the owner's act. It runs as the private Cloud Run service
`registry-mcp-off` on the public `python` image, called every 5 minutes, with the standard library alone, so that
nothing has to be built. Each call reads the server's requests and billed seconds of the last 10 minutes.
"""

import datetime
import http.server
import json
import os
import urllib.parse
import urllib.request

REQUESTS = "run.googleapis.com/request_count"
SECONDS = "run.googleapis.com/container/billable_instance_time"
WINDOW = 600
# us-central1, billed by request, for one vCPU and 256 MiB. Read on Google's pages on 29 December 2026.
REQUEST_DOLLARS = 0.40 / 1_000_000
SECOND_DOLLARS = 1 * 0.000024 + 0.25 * 0.0000025
PUBLIC = ("allUsers", "allAuthenticatedUsers")
INVOKER = "roles/run.invoker"


def dollars_a_day(requests, seconds):
    """What a day costs at the rate of these 10 minutes."""
    return 86400 / WINDOW * (requests * REQUEST_DOLLARS + seconds * SECOND_DOLLARS)


def total(answer):
    """The sum of one answer of the monitoring API. No series means that nothing happened."""
    if "executionErrors" in answer or "nextPageToken" in answer:
        raise RuntimeError("the numbers are incomplete")
    found = 0.0
    for series in answer.get("timeSeries", []):
        for point in series["points"]:
            value = point["value"]
            found += float(value["int64Value"] if "int64Value" in value else value["doubleValue"])
    return found


def closed(policy):
    """The policy without public access, or None if it gives none."""
    bindings = []
    changed = False
    for binding in policy.get("bindings", []):
        members = binding.get("members", [])
        if binding.get("role") == INVOKER and any(m in PUBLIC for m in members):
            changed = True
            members = [m for m in members if m not in PUBLIC]
        if members:
            bindings.append(dict(binding, members=members))
    return dict(policy, bindings=bindings) if changed else None


def series_url(project, region, service, metric, now):
    def stamp(when):
        return when.strftime("%Y-%m-%dT%H:%M:%SZ")

    query = {
        "filter": 'metric.type="%s" AND resource.type="cloud_run_revision" AND resource.labels.service_name="%s"'
                  ' AND resource.labels.location="%s"' % (metric, service, region),
        "interval.startTime": stamp(now - datetime.timedelta(seconds=WINDOW)),
        "interval.endTime": stamp(now),
        "aggregation.alignmentPeriod": "%ds" % WINDOW,
        "aggregation.perSeriesAligner": "ALIGN_SUM",
        "aggregation.crossSeriesReducer": "REDUCE_SUM",
    }
    return "https://monitoring.googleapis.com/v3/projects/%s/timeSeries?%s" % (project, urllib.parse.urlencode(query))


def check(call, now, project, region, service, mark):
    """One look. `call(method, url, body)` asks a Google API. Gives a line that says what was found and done."""
    requests = total(call("GET", series_url(project, region, service, REQUESTS, now), None))
    seconds = total(call("GET", series_url(project, region, service, SECONDS, now), None))
    cost = dollars_a_day(requests, seconds)
    said = "%.0f requests and %.0f billed seconds in 10 minutes: $%.2f a day, mark $%.2f" % (
        requests, seconds, cost, mark)
    # Not `cost < mark`, so that a mark of 0 closes even when nothing was asked.
    if not cost >= mark:
        return said + "; left as it is"
    url = "https://run.googleapis.com/v2/projects/%s/locations/%s/services/%s" % (project, region, service)
    policy = closed(call("GET", url + ":getIamPolicy?options.requestedPolicyVersion=3", None))
    if policy is None:
        return said + "; it has no public access already"
    if closed(call("POST", url + ":setIamPolicy", {"policy": policy})) is not None:
        raise RuntimeError("the public access is still there")
    return said + "; public access taken away"


def google(method, url, body):
    """Asks a Google API as the service's own account."""
    asked = urllib.request.Request(
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        headers={"Metadata-Flavor": "Google"})
    with urllib.request.urlopen(asked, timeout=10) as answer:
        token = json.load(answer)["access_token"]
    request = urllib.request.Request(
        url, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=20) as answer:
        return json.load(answer)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            status, said = 200, check(
                google, datetime.datetime.now(datetime.timezone.utc), os.environ["PROJECT"],
                os.environ["REGION"], os.environ["SERVICE"], float(os.environ.get("MARK", "5")))
        except Exception as error:  # A failed look changes nothing, and shows as a failed job.
            status, said = 500, "the look failed: %s" % error
        print(said, flush=True)
        self.send_response(status)
        self.send_header("content-type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write((said + "\n").encode())

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
