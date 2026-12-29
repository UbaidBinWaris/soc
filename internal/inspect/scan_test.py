import base64
import gzip
import hashlib
import json
import time
import unittest

from scan import Scanner

ME = {"Email": ["Sam.Roe@example.org"], "Phone": ["+92 300 1234567"], "Name": ["Sam Roe"], "User name": ["sam"],
      "Computer ID": ["0123456789abcdef0123456789abcdef"]}


class Scan(unittest.TestCase):
    def setUp(self):
        self.s = Scanner(ME)

    def test_finds_your_details_in_any_form(self):
        mail = "sam.roe@example.org"
        for text, want in {
            "hello SAM.ROE@example.org": "Email",
            "u=sam.roe%40example.org": "Email",
            hashlib.sha256(mail.encode()).hexdigest(): "Email (hashed)",
            "em=" + hashlib.md5(mail.encode()).hexdigest().upper() + "&x": "Email (hashed)",
            "923001234567": "Phone",
            "call 0300 1234567 now": "Phone",
            '{"tel":"(0300) 123-4567"}': "Phone",
            "tel=%2B92+300+1234567&x=1": "Phone",
            "id=0123456789abcdef0123456789abcdef": "Computer ID",
        }.items():
            self.assertIn(want, self.s.text(text), text)
        for prefix in ("", "a", "ab", '{"user":"'):
            text = base64.b64encode((prefix + mail + '"}').encode()).decode()
            self.assertIn("Email (encoded)", self.s.text(text), prefix)

    def test_short_names_need_a_whole_field(self):
        self.assertNotIn("User name", self.s.text("the same sample"))
        self.assertIn("User name", self.s.field("login", "sam"))
        self.assertNotIn("User name", self.s.field("q", "sample"))
        self.assertIn("Name", self.s.field("full", "Sam Roe"))

    def test_exact_values_do_not_match_inside_text(self):
        s = Scanner({}, {"Computer name": ["archlinux"]})
        self.assertEqual(s.field("url", "https://archlinux.org"), set())
        self.assertEqual(s.field("host", "ArchLinux"), {"Computer name"})

    def test_large_uploads_do_not_hang(self):
        for unit in (b"%41", b"a.", b"a1", b"@a.", b"{[", b"eyJ", b"4 ", b"4", b"(4-"):
            start = time.time()
            self.s.body(unit * (3_000_000 // len(unit)), "application/x-www-form-urlencoded")
            self.assertLess(time.time() - start, 3, unit)

    def test_bodies(self):
        event = {"events": [{"user": {"Email": "sam.roe@example.org"}, "ctx": {"device_id": "x1", "lat": 24.86071}}]}
        raw = json.dumps(event).encode()
        want = {"Email", "Tracking ID", "Exact location"}
        self.assertEqual(self.s.body(raw, "application/json"), want)
        self.assertEqual(self.s.body(gzip.compress(raw), "text/plain"), want)
        self.assertEqual(self.s.body(raw + b"\n" + raw), want)
        self.assertEqual(self.s.body(b"user=a&password=hunter2", "application/x-www-form-urlencoded"), {"Password"})
        self.assertEqual(self.s.pairs([("data", '{"dob":"1990-01-01"}')]), {"Date of birth"})
        form = b'--b\r\nContent-Disposition: form-data; name="f"; filename="cv.pdf"\r\n\r\nxx\r\n--b--'
        self.assertIn("File upload", self.s.body(form, "multipart/form-data; boundary=b"))

    def test_headers(self):
        got = self.s.headers([("Authorization", "Bearer abc"), ("Cookie", "_ga=GA1.2; theme=dark")])
        self.assertEqual(got, {"Sign-in token", "Tracking ID"})
        self.assertEqual(self.s.headers([("User-Agent", "curl/8"), ("Accept", "*/*")]), set())

    def test_no_false_alarms(self):
        for body in (b'{"image":"logo@2x.png","price":19.991,"lat":"none","count":4111111111111111}',
                     b'{"password":""}', b'{"t":1767034200123,"v":"1.2.3.4.5.6.7.8.9.10"}', b"\x89PNG\r\n\x1a\n\x00\xff", b"", b"{" * 5000, b'"text"', b"null"):
            self.assertEqual(self.s.body(body, "application/json"), set(), body[:40])
        self.assertIn("Payment card", self.s.field("card_number", "4111 1111 1111 1111"))
        self.assertNotIn("Payment card", self.s.field("card_number", "4111 1111 1111 1112"))

    def test_values_never_come_back(self):
        got = self.s.body(json.dumps({"password": "hunter2", "mail": "sam.roe@example.org", "x": "me@else.net"}).encode())
        for secret in ("hunter2", "sam.roe", "else.net"):
            self.assertNotIn(secret, " ".join(got))


if __name__ == "__main__":
    unittest.main()
