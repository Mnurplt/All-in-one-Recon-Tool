"""Offline renderers for results already collected by scan modules."""
import html
import json
from typing import Any, Dict, List


_RESULT_KEYS = ("ports", "subdomains", "directories", "vhosts")


def _display(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _result_rows(results: Dict[str, Any], key: str) -> List[Dict[str, Any]]:
    value = results.get(key, [])
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, dict)]


def render_html_report(results: Dict[str, Any]) -> str:
    """Render collected scan data as a self-contained HTML document."""
    metadata = [
        (key, value)
        for key, value in results.items()
        if key not in _RESULT_KEYS
    ]
    sections = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Recon report</title>",
        "<style>body{font:15px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0 2rem}th,td{border:1px solid #bbb;"
        "padding:.45rem;text-align:left;overflow-wrap:anywhere}th{background:#eee}</style>",
        "</head><body><h1>Recon report</h1>",
    ]

    if metadata:
        sections.append("<h2>Summary</h2><dl>")
        for key, value in metadata:
            sections.append(
                f"<dt>{html.escape(str(key))}</dt><dd>{html.escape(_display(value))}</dd>"
            )
        sections.append("</dl>")

    for key in _RESULT_KEYS:
        rows = _result_rows(results, key)
        sections.append(f"<h2>{html.escape(key.replace('_', ' ').title())}</h2>")
        if not rows:
            sections.append("<p>No results.</p>")
            continue
        columns = list(dict.fromkeys(column for row in rows for column in row))
        sections.append("<table><thead><tr>")
        sections.extend(f"<th>{html.escape(str(column))}</th>" for column in columns)
        sections.append("</tr></thead><tbody>")
        for row in rows:
            sections.append("<tr>")
            sections.extend(
                f"<td>{html.escape(_display(row.get(column)))}</td>"
                for column in columns
            )
            sections.append("</tr>")
        sections.append("</tbody></table>")

    sections.append("</body></html>")
    return "\n".join(sections)


def _markdown_cell(value: Any) -> str:
    return (
        html.escape(_display(value), quote=False)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", "<br>")
    )


def render_markdown_report(results: Dict[str, Any]) -> str:
    """Render collected scan data as a Markdown document."""
    lines = ["# Recon report", ""]
    metadata = [
        (key, value)
        for key, value in results.items()
        if key not in _RESULT_KEYS
    ]
    if metadata:
        lines.extend(["## Summary", ""])
        lines.extend(f"- **{_markdown_cell(key)}:** {_markdown_cell(value)}" for key, value in metadata)
        lines.append("")

    for key in _RESULT_KEYS:
        rows = _result_rows(results, key)
        lines.extend([f"## {key.replace('_', ' ').title()}", ""])
        if not rows:
            lines.extend(["No results.", ""])
            continue
        columns = list(dict.fromkeys(column for row in rows for column in row))
        lines.append("| " + " | ".join(_markdown_cell(column) for column in columns) + " |")
        lines.append("| " + " | ".join("---" for _ in columns) + " |")
        for row in rows:
            lines.append(
                "| " + " | ".join(_markdown_cell(row.get(column)) for column in columns) + " |"
            )
        lines.append("")
    return "\n".join(lines)
