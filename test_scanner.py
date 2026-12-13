import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import nemesiis_scanner as n  # noqa: E402


def ok(headers=None, hints=None, status=200):
    return {
        "status": status,
        "headers": headers or {},
        "body_hints": hints or [],
    }


class ParsingTests(unittest.TestCase):
    def test_parse_target_variants(self):
        self.assertEqual(
            n.parse_target("http://Example.com:8080/x"),
            ("example.com", "http", 8080),
        )
        self.assertEqual(n.parse_target("example.com"), ("example.com", None, None))
        self.assertEqual(n.parse_target("10.0.0.1"), ("10.0.0.1", None, None))
        self.assertEqual(n.parse_target("[::1]:8080"), ("::1", None, 8080))
        self.assertEqual(n.parse_target("host.local:8443"), ("host.local", None, 8443))

    def test_parse_target_rejects(self):
        for bad in ("ftp://example.com", "http://user:pw@example.com", "http://", "exa mple.com"):
            with self.assertRaises(ValueError, msg=bad):
                n.parse_target(bad)

    def test_parse_ports(self):
        self.assertEqual(n.parse_ports("80,443,80"), [80, 443])
        for bad in ("0", "70000", "abc"):
            with self.assertRaises(ValueError, msg=bad):
                n.parse_ports(bad)

    def test_parse_resolve(self):
        self.assertEqual(
            n.parse_resolve(["a.com:443:1.2.3.4"]), {("a.com", 443): "1.2.3.4"}
        )
        self.assertEqual(
            n.parse_resolve(["a.com:1.2.3.4"]), {("a.com", None): "1.2.3.4"}
        )
        with self.assertRaises(ValueError):
            n.parse_resolve(["a.com:notanip"])

    def test_expand_target(self):
        self.assertEqual(n.expand_target("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(n.expand_target("example.com/app"), ["example.com/app"])
        with self.assertRaises(ValueError):
            n.expand_target("10.0.0.0/8")

    def test_prepare_jobs_dedup_and_ports(self):
        jobs = n.prepare_jobs(["a.com", "a.com", "a.com:8080", "https://b.com"], [80, 443], {})
        keys = [(j["scheme"], j["host"], j["port"]) for j in jobs]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertIn(("http", "a.com", 80), keys)
        self.assertIn(("https", "a.com", 443), keys)
        self.assertIn(("https", "a.com", 8080), keys)
        self.assertIn(("http", "a.com", 8080), keys)
        self.assertIn(("https", "b.com", 443), keys)
        self.assertNotIn(("http", "b.com", 80), keys)

    def test_build_endpoint_resolve_and_host_header(self):
        ep = n.build_endpoint("a.com", 8443, "https", {("a.com", None): "10.1.1.1"})
        self.assertEqual(ep["connect"], "10.1.1.1")
        self.assertEqual(ep["host_header"], "a.com:8443")
        ep6 = n.build_endpoint("::1", 443, "https", {})
        self.assertEqual(ep6["host_header"], "[::1]")


class HelperTests(unittest.TestCase):
    def test_clean_strips_control_chars(self):
        self.assertNotIn("\x1b", n.clean("a\x1b[31mred"))
        self.assertEqual(len(n.clean("x" * 500, 50)), 50)

    def test_body_hints(self):
        self.assertIn(
            "ASP.NET Error Page",
            n.body_hints(b"<h1>Server Error in '/' Application.</h1>"),
        )
        self.assertIn(
            "WebForms ViewState", n.body_hints(b'<input name="__VIEWSTATE" value="x">')
        )
        self.assertIn("IIS Error Page", n.body_hints(b"<h2>IIS 10.0 Detailed Error - 404.0</h2>"))
        self.assertEqual(n.body_hints(b"hello"), [])

    def test_resolve_redirect(self):
        ep = n.build_endpoint("a.com", 80, "http", {})
        target, reason = n.resolve_redirect(ep, "/x", "https://a.com/?t=1", {})
        self.assertIsNone(reason)
        new_ep, path = target
        self.assertEqual((new_ep["scheme"], new_ep["port"], path), ("https", 443, "/?t=1"))

        target, _ = n.resolve_redirect(ep, "/x", "/rel?a=b", {})
        self.assertEqual(target[1], "/rel?a=b")

        target, reason = n.resolve_redirect(ep, "/x", "http://evil.com/", {})
        self.assertIsNone(target)
        self.assertIn("outro host", reason)

        target, reason = n.resolve_redirect(ep, "/x", "ftp://a.com/", {})
        self.assertIsNone(target)


class FingerprintTests(unittest.TestCase):
    def test_aspnet_strong(self):
        fp = n.fingerprint([ok({"server": ["Microsoft-IIS/10.0"], "x-powered-by": ["ASP.NET"]})])
        self.assertEqual(fp["classification"], "ASPNET_STRONG")
        self.assertEqual(fp["iis_versions"], ["10.0"])
        self.assertTrue(fp["windows_hint"])

    def test_aspnet_version_header(self):
        fp = n.fingerprint([ok({"x-aspnet-version": ["4.0.30319"]})])
        self.assertEqual(fp["classification"], "ASPNET_STRONG")

    def test_possible_aspnet_cookie_multiple_set_cookie(self):
        fp = n.fingerprint(
            [ok({"set-cookie": ["a=b", "ASP.NET_SessionId=xyz; path=/"]})]
        )
        self.assertEqual(fp["classification"], "POSSIBLE_ASPNET")

    def test_iis_only_and_generic(self):
        self.assertEqual(
            n.fingerprint([ok({"server": ["Microsoft-IIS/8.5"]})])["classification"],
            "IIS_ONLY",
        )
        self.assertEqual(
            n.fingerprint([ok({"server": ["nginx"]})])["classification"],
            "HTTP_RESPONDED",
        )

    def test_no_fingerprint(self):
        self.assertEqual(
            n.fingerprint([{"error": "Timeout"}])["classification"], "NO_FINGERPRINT"
        )

    def test_hops_are_included(self):
        final = ok({"server": ["Microsoft-IIS/10.0"], "x-powered-by": ["ASP.NET"]})
        final["hops"] = [ok({"server": ["Apache/2.4"]}, status=301)]
        fp = n.fingerprint([final])
        self.assertEqual(fp["classification"], "ASPNET_STRONG")
        self.assertEqual(fp["servers"], ["Apache/2.4", "Microsoft-IIS/10.0"])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        p = self.path
        if p.startswith("/robots"):
            self.send_response(301)
            self.send_header("Location", "http://other.example.com/x")
        elif p.startswith("/WebResource"):
            self.send_response(302)
            self.send_header("Location", p)  # loop
        elif p.startswith("/final"):
            self.send_response(200)
            self.send_header("Server", "Microsoft-IIS/10.0")
            self.send_header("X-Powered-By", "ASP.NET")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        else:
            self.send_response(301)
            self.send_header("Server", "Apache/2.4")
            self.send_header("Location", "/final?tenant=Foo")
        self.send_header("Content-Length", "0")
        self.end_headers()


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ep = n.build_endpoint("127.0.0.1", cls.port, "http", {})

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def probe(self, result, path):
        return next(r for r in result["results"] if r["path"] == path)

    def test_without_follow(self):
        r = n.run_scan(self.ep, 3, False)
        self.assertEqual(r["fingerprint"]["classification"], "HTTP_RESPONDED")
        self.assertEqual(self.probe(r, "/")["status"], 301)
        self.assertEqual(self.probe(r, "/")["hops"], [])

    def test_with_follow(self):
        r = n.run_scan(self.ep, 3, False, follow=True, max_redirects=3, resolve_map={})
        self.assertEqual(r["fingerprint"]["classification"], "ASPNET_STRONG")

        root = self.probe(r, "/")
        self.assertEqual(root["status"], 200)
        self.assertEqual(len(root["hops"]), 1)

        self.assertIn("outro host", self.probe(r, "/robots.txt")["redirect_skipped"])
        self.assertIn("loop", self.probe(r, "/WebResource.axd")["redirect_skipped"])

    def test_max_redirects_limit(self):
        r = n.fetch(self.ep, "/", 3, False, True, 1, {})
        # 1 salto permitido: / -> /final (200) cabe; limite 1 não quebra
        self.assertEqual(r["status"], 200)

    def test_connection_refused_aborts_early(self):
        dead = n.build_endpoint("127.0.0.1", 1, "http", {})
        r = n.run_scan(dead, 1, False)
        self.assertEqual(len(r["results"]), 1)
        self.assertIn("error", r["results"][0])
        self.assertEqual(r["fingerprint"]["classification"], "NO_FINGERPRINT")


if __name__ == "__main__":
    unittest.main()
