"""Render a catalogue comparison as a self-contained, read-only HTML page."""

import json
from importlib.resources import files
from pathlib import Path

from nomad_plugins.files import atomic_text_output


def write_review_html(payload: dict, output: Path) -> None:
    assets = files('nomad_plugins').joinpath('review_assets')
    # Repository text must not terminate the embedded JSON script.
    encoded = json.dumps(payload, ensure_ascii=True).replace('<', '\\u003c')
    html = assets.joinpath('template.html').read_text(encoding='utf-8')
    html = html.replace(
        '__REVIEW_STYLE__', assets.joinpath('style.css').read_text('utf-8')
    )
    html = html.replace(
        '__REVIEW_CORE__', assets.joinpath('core.js').read_text('utf-8')
    )
    html = html.replace('__REVIEW_UI__', assets.joinpath('ui.js').read_text('utf-8'))
    html = html.replace('__REVIEW_DATA__', encoded)
    with atomic_text_output(output) as stream:
        stream.write(html)
