from core.report import render_html_report, render_markdown_report


def test_html_report_is_self_contained_and_escapes_collected_data():
    report = render_html_report(
        {
            "target": "<example>",
            "concurrency": 10,
            "ports": [{"port": 443, "banner": "<script>alert(1)</script>"}],
        }
    )

    assert "<!doctype html>" in report
    assert "&lt;example&gt;" in report
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in report
    assert "<script>" not in report
    assert "https://" not in report


def test_markdown_report_contains_existing_results_and_escapes_cells():
    report = render_markdown_report(
        {
            "target": "example.com",
            "directories": [{"path": "/a|b<script>", "status_code": 200}],
        }
    )

    assert "- **target:** example.com" in report
    assert "| /a\\|b&lt;script&gt; | 200 |" in report
    assert "## Ports" in report
    assert "No results." in report
