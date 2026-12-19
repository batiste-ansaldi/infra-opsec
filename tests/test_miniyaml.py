import unittest

from infra_opsec import miniyaml
from infra_opsec.miniyaml import YamlError, parse


class ParseTests(unittest.TestCase):
    def test_nested_mapping_and_scalars(self):
        text = (
            "---\n"
            "all:  # root\n"
            "  hosts:\n"
            "    db1.example.test:\n"
            "      ansible_host: 192.0.2.10\n"
            "    web1.example.test:\n"
            "      ansible_host: \"198.51.100.20\"\n"
            "      note: 'it''s # not a comment'\n"
            "    empty.example.test:\n"
        )
        tree = parse(text)
        hosts = tree["all"]["hosts"]
        self.assertEqual(hosts["db1.example.test"], {"ansible_host": "192.0.2.10"})
        self.assertEqual(hosts["web1.example.test"]["ansible_host"], "198.51.100.20")
        self.assertEqual(hosts["web1.example.test"]["note"], "it's # not a comment")
        self.assertIsNone(hosts["empty.example.test"])

    def test_lists_indented_and_flush(self):
        self.assertEqual(parse("a:\n  - x\n  - 'y'\nb:\n- z\n"),
                         {"a": ["x", "y"], "b": ["z"]})

    def test_everything_is_a_string(self):
        self.assertEqual(parse("a: 123\nb: true\nc: null\n"),
                         {"a": "123", "b": "true", "c": "null"})

    def test_empty_document(self):
        self.assertEqual(parse("# only a comment\n"), {})


class RejectTests(unittest.TestCase):
    def assertRejected(self, text, line):
        with self.assertRaises(YamlError) as ctx:
            parse(text)
        self.assertIn(f"line {line}:", str(ctx.exception))

    def test_unsupported_constructs(self):
        cases = {
            "anchor": "a: &x 1\n",
            "alias": "a: *x\n",
            "tag": "a: !!str 1\n",
            "flow map": "a: {b: c}\n",
            "flow list": "a: [b, c]\n",
            "block scalar": "a: |\n  text\n",
            "folded scalar": "a: >\n  text\n",
            "merge key": "<<: *x\n",
            "complex key": "? a\n",
            "mapping in list": "a:\n  - b: c\n",
            "bad escape": 'a: "\\n"\n',
            "unterminated": "a: 'x\n",
            "not a mapping": "just text\n",
            "duplicate key": "a: 1\na: 2\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                with self.assertRaises(YamlError):
                    parse(text)

    def test_tab_indentation(self):
        self.assertRejected("a:\n\tb: c\n", 2)

    def test_second_document(self):
        self.assertRejected("a: 1\n---\nb: 2\n", 2)

    def test_unexpected_indentation(self):
        self.assertRejected("a: 1\n  b: 2\n", 2)

    def test_depth_bomb(self):
        text = "".join("  " * i + "k:\n" for i in range(miniyaml.MAX_DEPTH + 5))
        with self.assertRaises(YamlError):
            parse(text)


if __name__ == "__main__":
    unittest.main()
