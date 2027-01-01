"""The off switch against a made-up Google. Run: python3 -m unittest discover -s tools/mcp/off"""

import datetime
import unittest
import urllib.parse

import off_switch

NOW = datetime.datetime(2027, 1, 1, 12, 0, tzinfo=datetime.timezone.utc)
OTHER = {"role": "roles/run.developer", "members": ["serviceAccount:deploy@example"]}


def series(value, key="int64Value"):
    return {"timeSeries": [{"points": [{"value": {key: value}}]}]}


class Google:
    def __init__(self, requests=0, seconds=0.0, public=True, keeps_access=False):
        self.numbers = {off_switch.REQUESTS: series(str(requests)), off_switch.SECONDS: series(seconds, "doubleValue")}
        members = ["allUsers", "user:owner@example"] if public else ["user:owner@example"]
        self.policy = {"etag": "abc", "version": 1,
                       "bindings": [{"role": "roles/run.invoker", "members": members}, OTHER]}
        self.keeps_access = keeps_access
        self.asked = []
        self.set = None

    def __call__(self, method, url, body):
        self.asked.append((method, url))
        if "monitoring.googleapis.com" in url:
            wanted = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["filter"][0]
            return self.numbers[wanted.split('"')[1]]
        if url.endswith(":setIamPolicy"):
            self.set = body["policy"]
            return self.policy if self.keeps_access else self.set
        return self.policy


def look(google, mark=5.0):
    return off_switch.check(google, NOW, "p", "us-central1", "registry-mcp", mark)


class Costs(unittest.TestCase):
    def test_ten_requests_a_second_stay_under_the_mark(self):
        self.assertLess(off_switch.dollars_a_day(10 * 600, 600), 3)

    def test_a_hundred_a_second_do_not(self):
        self.assertGreater(off_switch.dollars_a_day(100 * 600, 600), 5)


class Looks(unittest.TestCase):
    def test_ordinary_use_changes_nothing(self):
        google = Google(requests=600, seconds=60.0)
        self.assertIn("left as it is", look(google))
        self.assertIsNone(google.set)
        self.assertEqual(len(google.asked), 2)

    def test_over_the_mark_takes_the_public_access_and_nothing_else(self):
        google = Google(requests=100 * 600, seconds=600.0)
        self.assertIn("taken away", look(google))
        self.assertEqual(google.set, {"etag": "abc", "version": 1, "bindings": [
            {"role": "roles/run.invoker", "members": ["user:owner@example"]}, OTHER]})

    def test_a_mark_of_zero_closes_without_any_request(self):
        google = Google()
        self.assertIn("taken away", look(google, mark=0.0))
        self.assertIsNotNone(google.set)

    def test_it_never_gives_access(self):
        google = Google(requests=100 * 600, seconds=600.0, public=False)
        self.assertIn("no public access already", look(google))
        self.assertIsNone(google.set)

    def test_no_series_means_nothing_happened(self):
        google = Google()
        google.numbers = {off_switch.REQUESTS: {}, off_switch.SECONDS: {}}
        self.assertIn("left as it is", look(google))

    def test_access_that_stays_is_a_failure(self):
        with self.assertRaises(RuntimeError):
            look(Google(requests=100 * 600, seconds=600.0, keeps_access=True))

    def test_incomplete_numbers_are_a_failure_and_change_nothing(self):
        google = Google()
        google.numbers[off_switch.REQUESTS] = {"executionErrors": [{}]}
        with self.assertRaises(RuntimeError):
            look(google)
        self.assertIsNone(google.set)

    def test_the_question_is_about_this_service_and_ten_minutes(self):
        url = off_switch.series_url("p", "us-central1", "registry-mcp", off_switch.REQUESTS, NOW)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertIn('resource.labels.service_name="registry-mcp"', query["filter"][0])
        self.assertEqual(query["interval.startTime"], ["2027-01-01T11:50:00Z"])
        self.assertEqual(query["interval.endTime"], ["2027-01-01T12:00:00Z"])


if __name__ == "__main__":
    unittest.main()
