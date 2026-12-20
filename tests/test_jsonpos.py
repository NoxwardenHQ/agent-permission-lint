import unittest

from agent_permission_lint.jsonpos import JSONParseError, parse


class JsonPosTests(unittest.TestCase):
    def test_values_and_positions(self):
        doc = parse('{\n  "a": [1, "x"],\n  "b": {"c": true}\n}\n')
        self.assertEqual(doc.value, {"a": [1, "x"], "b": {"c": True}})
        span = doc.spans[("a", 1)]
        self.assertEqual((span.line, span.col, span.end_line, span.end_col), (2, 12, 2, 15))
        self.assertEqual(doc.key_spans[("b",)].line, 3)
        self.assertEqual(doc.spans[("b", "c")].col, 14)

    def test_comments_and_trailing_commas(self):
        text = '{\n  // comment\n  "servers": {"x": {"command": "a",},}, /* block */\n}'
        doc = parse(text)
        self.assertEqual(doc.value, {"servers": {"x": {"command": "a"}}})
        self.assertEqual(doc.spans[("servers", "x", "command")].line, 3)

    def test_slashes_inside_strings_are_not_comments(self):
        doc = parse('{"url": "https://example.com/a//b", "p": "/* no */"}')
        self.assertEqual(doc.value["url"], "https://example.com/a//b")
        self.assertEqual(doc.value["p"], "/* no */")

    def test_duplicate_keys_are_recorded_and_last_wins(self):
        doc = parse('{"s": {"a": 1,\n "a": 2}}')
        self.assertEqual(doc.value["s"]["a"], 2)
        self.assertEqual(len(doc.duplicates), 1)
        dup = doc.duplicates[0]
        self.assertEqual((dup.path, dup.key, dup.first.line, dup.second.line), (("s",), "a", 1, 2))

    def test_escapes_and_surrogate_pairs(self):
        doc = parse(r'{"t": "a\u200bb\n\udb40\udc41"}')
        self.assertEqual(doc.value["t"], "a\u200bb\n\U000E0041")

    def test_bom_is_ignored(self):
        self.assertEqual(parse('\ufeff{"a": 1}').value, {"a": 1})

    def test_errors_report_position(self):
        for text in ('{"a": }', '{"a": 1', '{"a" 1}', '', '[1, 2', '{"a": "x\ny"}', '{"a": 1} x'):
            with self.subTest(text=text):
                with self.assertRaises(JSONParseError) as ctx:
                    parse(text)
                self.assertGreaterEqual(ctx.exception.line, 1)

    def test_nearest_ancestor_span(self):
        doc = parse('{"a": {"b": 1}}')
        self.assertEqual(doc.span(("a", "missing")), doc.spans[("a",)])


if __name__ == "__main__":
    unittest.main()
