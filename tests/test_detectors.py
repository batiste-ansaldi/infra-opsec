import unittest

from infra_opsec.detectors import (
    find_all, find_home_paths, find_internal_domains, find_private_ips,
)


def values(fn, line):
    return [m.value for m in fn(line)]


class PrivateIpTests(unittest.TestCase):
    def test_accepts_private_addresses(self):
        for ip in ("10.0.0.5", "172.31.255.10", "192.168.255.7"):
            with self.subTest(ip=ip):
                self.assertEqual(values(find_private_ips, f"host at {ip} up"), [ip])

    def test_rejects_invalid_octets(self):
        for text in ("10.999.999.999", "10.0.0.256", "192.168.255.300"):
            with self.subTest(text=text):
                self.assertEqual(find_private_ips(text), [])

    def test_rejects_non_private_and_version_strings(self):
        for text in ("1.2.3.4", "version 1.2.3.4 released", "203.0.113.5",
                     "198.51.100.7", "192.0.2.1"):
            with self.subTest(text=text):
                self.assertEqual(find_private_ips(text), [])

    def test_rejects_longer_dotted_runs_and_glued_text(self):
        for text in ("10.0.0.5.7", "1.10.0.0.5", "v10.0.0.5", "x10.0.0.5", "10.0.0.5a"):
            with self.subTest(text=text):
                self.assertEqual(find_private_ips(text), [])

    def test_rejects_leading_zeros(self):
        self.assertEqual(find_private_ips("010.0.0.5"), [])
        self.assertEqual(find_private_ips("10.00.0.5"), [])

    def test_cidr_forms(self):
        for text, ip in (("route 10.0.0.0/24 via", "10.0.0.0"),
                         ("net=172.31.255.0/24", "172.31.255.0"),
                         ("192.168.255.0/24,", "192.168.255.0"),
                         ("10.0.0.5/32", "10.0.0.5")):
            with self.subTest(text=text):
                self.assertEqual(values(find_private_ips, text), [ip])

    def test_public_cidr_is_ignored(self):
        self.assertEqual(find_private_ips("allow 203.0.113.0/24"), [])

    def test_ip_port_forms(self):
        for text, ip in (("http://10.0.0.5:8080/x", "10.0.0.5"),
                         ("ssh 192.168.255.7:22", "192.168.255.7"),
                         ("172.31.255.10:443", "172.31.255.10")):
            with self.subTest(text=text):
                self.assertEqual(values(find_private_ips, text), [ip])

    def test_public_ip_port_is_ignored(self):
        self.assertEqual(find_private_ips("203.0.113.5:8080"), [])

    def test_span_covers_only_the_address(self):
        text = "x 10.0.0.5:80"
        m = find_private_ips(text)[0]
        self.assertEqual(text[m.start:m.end], "10.0.0.5")

    def test_two_addresses_on_one_line(self):
        self.assertEqual(values(find_private_ips, "10.0.0.5 and 192.168.255.7"),
                         ["10.0.0.5", "192.168.255.7"])


class InternalDomainTests(unittest.TestCase):
    def test_each_suffix(self):
        for host in ("host1.lan", "printer.local", "api.corp.internal", "nas.home.arpa"):
            with self.subTest(host=host):
                self.assertEqual(values(find_internal_domains, f"ssh {host}"), [host])

    def test_case_insensitive(self):
        self.assertEqual(values(find_internal_domains, "HOST1.LAN"), ["HOST1.LAN"])

    def test_trailing_sentence_dot(self):
        self.assertEqual(values(find_internal_domains, "see host1.lan."), ["host1.lan"])

    def test_rejects_non_internal(self):
        for text in ("lan.example.com", "example.com", "db1.example.test", "local",
                     ".local", "host.local.example.test", "foo.localhost",
                     "host.landing", "x.internals"):
            with self.subTest(text=text):
                self.assertEqual(find_internal_domains(text), [])


# One statement per source line, so that the self-audit reads them as imports too.
IMPORT_LINES = """\
from werkzeug.local import LocalProxy
    from werkzeug.local import (
import x.local
import os, x.local as y
import x.local  # why
"""
COMMENTED_IMPORT = """\
from x.local import y  # on printer.local
"""


class DottedLocalInCodeTests(unittest.TestCase):
    def test_call_and_python_import_are_ignored(self):
        for text in ("data = threading.local()", *IMPORT_LINES.splitlines()):
            with self.subTest(text=text):
                self.assertEqual(find_internal_domains(text), [])

    def test_host_names_are_still_reported(self):
        for text in ("ssh printer.local", "printer.local (office)", "import os  # printer.local",
                     "from printer.local we copy", "import logs from printer.local",
                     'import_from("printer.local")', COMMENTED_IMPORT.strip()):
            with self.subTest(text=text):
                self.assertEqual(values(find_internal_domains, text), ["printer.local"])

    def test_other_suffixes_are_not_affected(self):
        self.assertEqual(values(find_internal_domains, "host1.lan(2)"), ["host1.lan"])
        self.assertEqual(values(find_internal_domains, "import host1.lan"), ["host1.lan"])


class ClusterDnsTests(unittest.TestCase):
    def test_cluster_dns_is_ignored(self):
        for text in ("svc.cluster.local", "db.prod.svc.cluster.local:5432",
                     "cluster.local", "SVC.Cluster.Local."):
            with self.subTest(text=text):
                self.assertEqual(find_internal_domains(text), [])

    def test_lookalike_is_reported(self):
        self.assertEqual(values(find_internal_domains, "mycluster.local"), ["mycluster.local"])


class WholeBlockTests(unittest.TestCase):
    def test_block_with_its_own_prefix_is_ignored(self):
        for text in ("10.0.0.0/8", "net: 172.16.0.0/12,", "192.168.0.0/16."):
            with self.subTest(text=text):
                self.assertEqual(find_private_ips(text), [])

    def test_anything_else_is_reported(self):
        for text, ip in (("10.0.0.0", "10.0.0.0"), ("10.0.0.0/24", "10.0.0.0"),
                         ("10.0.0.0/16", "10.0.0.0"), ("10.0.0.0/80", "10.0.0.0"),
                         ("10.0.0.5/8", "10.0.0.5"), ("10.0.0.0:8", "10.0.0.0"),
                         ("192.168.255.0/16", "192.168.255.0"),
                         ("172.31.255.0/12", "172.31.255.0")):
            with self.subTest(text=text):
                self.assertEqual(values(find_private_ips, text), [ip])


class HomePathTests(unittest.TestCase):
    def test_home_and_users(self):
        self.assertEqual(values(find_home_paths, "cat /home/alice/.ssh/config"), ["/home/alice"])
        self.assertEqual(values(find_home_paths, "open /Users/bob/Library/x"), ["/Users/bob"])

    def test_rejects(self):
        for text in ("/home/", "/home", "/opt/home/alice", "src/Users/bob",
                     "/home/runner/work", "/Users/Shared/x", "/home/<name>"):
            with self.subTest(text=text):
                self.assertEqual(find_home_paths(text), [])

    def test_linuxbrew_is_not_a_person(self):
        self.assertEqual(find_home_paths("/home/linuxbrew/.linuxbrew/bin/brew"), [])

    def test_name_starting_like_linuxbrew_is_reported(self):
        self.assertEqual(values(find_home_paths, "/home/alice/linuxbrew"), ["/home/alice"])

    def test_trailing_dot_is_not_part_of_the_name(self):
        self.assertEqual(values(find_home_paths, "in /home/alice."), ["/home/alice"])


class FindAllTests(unittest.TestCase):
    def test_kinds(self):
        line = "10.0.0.5 host1.lan /home/alice"
        self.assertEqual([m.kind for m in find_all(line)],
                         ["private-ip", "internal-domain", "home-path"])


if __name__ == "__main__":
    unittest.main()
