"""Example ABOVE 3.0 plugin.

This example demonstrates a simple local plugin.
It is disabled by default and must be explicitly allowlisted in config.

To enable (trusted local plugin only):
  plugins:
    enabled: true
    plugin_dir: "plugins"
    allowlist: ["example_severity_tagger"]
"""

PLUGIN_META = {
    "name": "example_severity_tagger",
    "version": "1.0.0",
    "description": "Example plugin that tags high-severity findings in summaries.",
    "type": "ai_report_processor",
    "author": "ABOVE Project",
    "compatible_above": ">=3.0.0",
}


class SeverityTaggerPlugin:
    meta = PLUGIN_META

    def setup(self, config=None):
        self.enabled = True

    def teardown(self):
        self.enabled = False

    def process_summary(self, report: dict) -> str:
        findings = report.get("findings", [])
        highs = [f for f in findings if f.get("severity") in {"high", "critical"}]
        if not highs:
            return "No high/critical findings observed."
        return f"High/Critical findings observed: {len(highs)}. Prioritize review."


plugin = SeverityTaggerPlugin()
