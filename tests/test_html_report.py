from __future__ import annotations

import json
import unittest

from htmlgenerator import escape_json_for_html
from html.parser import HTMLParser
from htmlgenerator import generate_report


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.script_count = 0
        self.in_report_data = False
        self.report_data = ""

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.script_count += 1

            if dict(attrs).get("id") == "all-data":
                self.in_report_data = True

    def handle_data(self, data):
        if self.in_report_data:
            self.report_data += data

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_report_data = False



class HtmlReportTests(unittest.TestCase):

    def test_json_escaping_preserves_original_data(self):
        data = {"strings": ["</script>"]}

        result = escape_json_for_html(data)

        self.assertNotIn("<", result)
        self.assertNotIn(">", result)
        self.assertEqual(json.loads(result), data)

    def test_generate_report_prevents_script_injection(self):
        payload = (
            "</script>"
            "<script>window.injected = true;</script>"
        )

        data = {
            "/usr/bin/example": {
                "strings": [payload]
            }
        }

        report = generate_report(data)

        parser = ReportParser()
        parser.feed(report)
        parser.close()

        self.assertEqual(parser.script_count, 2)
        self.assertEqual(json.loads(parser.report_data), data)


if __name__ == "__main__":
    unittest.main()