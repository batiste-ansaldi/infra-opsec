import json
import tempfile
import unittest
from pathlib import Path

from infra_opsec.denylist import Denylist, DenylistError, detect_format, load_denylist


class LoaderCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def load(self, name, content, fmt="auto"):
        path = self.dir / name
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        return load_denylist(path, fmt).values


class TextTests(LoaderCase):
    def test_comments_blank_lines_and_case(self):
        got = self.load("a.txt", "# header\n\nDB1.example.test  # trailing\n192.0.2.10\n   \nnas\n")
        self.assertEqual(got, {"db1.example.test", "192.0.2.10", "nas"})


class HostsTests(LoaderCase):
    def test_hosts_file(self):
        got = self.load("hosts", "127.0.0.1 localhost\n::1 ip6-localhost\n"
                                 "192.0.2.10 db1.example.test db1 # note\n"
                                 "198.51.100.5 web1.example.test\n")
        self.assertEqual(got, {"192.0.2.10", "db1.example.test", "db1",
                               "198.51.100.5", "web1.example.test"})

    def test_bad_line_reports_line_number_only(self):
        with self.assertRaises(DenylistError) as ctx:
            self.load("hosts", "192.0.2.10 db1.example.test\nsecret-token-xyz db2\n", "hosts")
        self.assertIn("line 2", str(ctx.exception))
        self.assertNotIn("secret-token-xyz", str(ctx.exception))


class IniTests(LoaderCase):
    def test_inventory(self):
        text = (
            "ungrouped.example.test\n"
            "[web]\n"
            "web1.example.test ansible_host=192.0.2.21 ansible_user=deploy\n"
            "web[01:03].example.com\n"
            "db1.example.test:2222 ansible_ssh_host='198.51.100.9'  # note\n"
            "; comment\n"
            "[web:vars]\n"
            "ansible_host=203.0.113.99\n"
            "[prod:children]\n"
            "web\n"
        )
        got = self.load("inv.ini", text)
        self.assertEqual(got, {
            "ungrouped.example.test", "web1.example.test", "192.0.2.21",
            "web01.example.com", "web02.example.com", "web03.example.com",
            "db1.example.test", "198.51.100.9",
        })

    def test_range_cap(self):
        with self.assertRaises(DenylistError):
            self.load("inv.ini", "[a]\nh[0000:9999].example.test\n")

    def test_alpha_range(self):
        self.assertEqual(self.load("inv.ini", "[a]\nn[a:c].example.test\n"),
                         {"na.example.test", "nb.example.test", "nc.example.test"})

    def test_malformed_header(self):
        with self.assertRaises(DenylistError):
            self.load("inv.ini", "[web\n")


class YamlTests(LoaderCase):
    def test_inventory(self):
        text = (
            "all:\n"
            "  hosts:\n"
            "    db1.example.test:\n"
            "      ansible_host: 192.0.2.10\n"
            "  children:\n"
            "    web:\n"
            "      hosts:\n"
            "        web1.example.test:\n"
            "          ansible_host: \"198.51.100.20\"\n"
            "        web2.example.test:\n"
        )
        self.assertEqual(self.load("inv.yml", text), {
            "db1.example.test", "192.0.2.10", "web1.example.test",
            "198.51.100.20", "web2.example.test",
        })

    def test_unsupported_yaml_is_refused(self):
        with self.assertRaises(DenylistError) as ctx:
            self.load("inv.yml", "all:\n  hosts: {a: b}\n")
        self.assertIn("line 2", str(ctx.exception))


class JsonTests(LoaderCase):
    def test_ansible_inventory_list(self):
        data = {
            "_meta": {"hostvars": {
                "db1.example.test": {"ansible_host": "192.0.2.10", "other": 1},
                "web1.example.test": {},
            }},
            "all": {"children": ["web", "ungrouped"]},
            "web": {"hosts": ["web1.example.test", "web2.example.test"]},
        }
        self.assertEqual(self.load("inv.json", data), {
            "db1.example.test", "192.0.2.10", "web1.example.test", "web2.example.test",
        })

    def test_invalid_json(self):
        with self.assertRaises(DenylistError):
            self.load("inv.json", "{not json")

    def test_json_must_be_an_object(self):
        with self.assertRaises(DenylistError):
            self.load("inv.json", "[1, 2]")


class DetectionTests(LoaderCase):
    def test_detect_format(self):
        self.assertEqual(detect_format("x.yaml", ""), "yaml")
        self.assertEqual(detect_format("x.json", ""), "json")
        self.assertEqual(detect_format("x", '{"a": 1}'), "json")
        self.assertEqual(detect_format("x", "[web]\nh\n"), "ini")
        self.assertEqual(detect_format("hosts", "x"), "hosts")
        self.assertEqual(detect_format("x", "192.0.2.1 db1.example.test\n"), "hosts")
        self.assertEqual(detect_format("x", "192.0.2.1\n"), "text")
        self.assertEqual(detect_format("x", "nas\n"), "text")

    def test_unknown_format_and_missing_file(self):
        with self.assertRaises(DenylistError):
            load_denylist(self.dir / "nope", "bogus")
        with self.assertRaises(DenylistError):
            load_denylist(self.dir / "nope")

    def test_non_utf8(self):
        path = self.dir / "bin.txt"
        path.write_bytes(b"\xff\xfe\x00")
        with self.assertRaises(DenylistError):
            load_denylist(path)


class BoundaryTests(unittest.TestCase):
    def names(self, deny, line):
        return [v for _, _, v in Denylist(deny).find(line)]

    def test_short_name_does_not_match_longer_word(self):
        self.assertEqual(self.names(["nas"], "the nasal spray"), [])
        self.assertEqual(self.names(["nas"], "bonas and nas2 and my_nas and backup-nas"), [])

    def test_short_name_matches_as_a_token(self):
        self.assertEqual(self.names(["nas"], "mount nas now"), ["nas"])
        self.assertEqual(self.names(["nas"], "nas.example.test"), ["nas"])
        self.assertEqual(self.names(["nas"], "host=nas;"), ["nas"])

    def test_case_insensitive(self):
        self.assertEqual(self.names(["NAS"], "Mount nAs"), ["nas"])
        self.assertEqual(self.names(["db1.Example.Test"], "DB1.EXAMPLE.TEST"),
                         ["db1.example.test"])

    def test_longest_value_wins(self):
        self.assertEqual(self.names(["nas", "nas.example.test"], "nas.example.test"),
                         ["nas.example.test"])

    def test_ip_boundaries(self):
        self.assertEqual(self.names(["192.0.2.1"], "192.0.2.10"), [])
        self.assertEqual(self.names(["192.0.2.1"], "192.0.2.1.5"), [])
        self.assertEqual(self.names(["192.0.2.1"], "1.192.0.2.1"), [])
        self.assertEqual(self.names(["192.0.2.1"], "192.0.2.1"), ["192.0.2.1"])

    def test_ip_with_port_cidr_and_sentence_dot(self):
        for line in ("192.0.2.1:22", "192.0.2.1/24", "at 192.0.2.1.", "(192.0.2.1)"):
            with self.subTest(line=line):
                self.assertEqual(self.names(["192.0.2.1"], line), ["192.0.2.1"])

    def test_regex_metacharacters_are_literal(self):
        self.assertEqual(self.names(["a.b"], "axb"), [])


if __name__ == "__main__":
    unittest.main()
