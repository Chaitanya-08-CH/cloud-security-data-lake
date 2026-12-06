"""Render a static HTML report for a pipeline run."""
from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, select_autoescape

TEMPLATE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Cloud security data lake: run report</title>
<style>
body{font:15px/1.55 system-ui,sans-serif;margin:0;background:#0f1b2d;color:#e8eef7}
main{max-width:1060px;margin:0 auto;padding:2rem 1.25rem 4rem}
h1{font-size:1.9rem;margin:0 0 .3rem}h2{margin:2.2rem 0 .8rem;font-size:1.3rem}
.muted{color:#93a3ba}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.75rem;margin-top:1.25rem}
.stat{background:#15243a;border:1px solid #26395a;border-radius:10px;padding:.8rem 1rem}.stat b{display:block;font-size:1.5rem}
table{width:100%;border-collapse:collapse;background:#15243a;border:1px solid #26395a;border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:.55rem .75rem;border-bottom:1px solid #26395a;vertical-align:top;font-size:.9rem}th{color:#93a3ba;font-weight:600}
.sev{font-weight:700;text-transform:capitalize}.critical{color:#ff6b6b}.high{color:#ffb547}.medium{color:#7aa2ff}.low{color:#93a3ba}
.pass{color:#3dd68c;font-weight:700}.fail{color:#ff6b6b;font-weight:700}code{font-size:.85em}
</style></head><body><main>
<h1>Cloud security data lake: run report</h1>
<p class="muted">Generated {{ generated }}. Input: {{ source }}.</p>
<div class="grid">
<div class="stat"><b>{{ "{:,}".format(ingest.records_loaded) }}</b><span class="muted">records loaded this run</span></div>
<div class="stat"><b>{{ "{:,}".format(silver_rows) }}</b><span class="muted">unique events in silver</span></div>
<div class="stat"><b>{{ ingest.files_loaded }}</b><span class="muted">files loaded ({{ ingest.files_skipped }} skipped as already loaded)</span></div>
<div class="stat"><b>{{ ingest.files_quarantined }}</b><span class="muted">files quarantined</span></div>
<div class="stat"><b>{{ detections|length }}</b><span class="muted">detections</span></div>
<div class="stat"><b>{{ seconds }}s</b><span class="muted">pipeline run time</span></div>
</div>
<h2>Detections</h2>
{% if detections %}<table><tr><th>Severity</th><th>Rule</th><th>MITRE ATT&amp;CK</th><th>Account</th><th>Actor</th><th>First seen (UTC)</th><th>Events</th><th>Evidence</th></tr>
{% for d in detections %}<tr><td class="sev {{ d.severity }}">{{ d.severity }}</td><td>{{ d.title }}</td><td>{{ d.mitre }}</td><td><code>{{ d.account_id }}</code></td>
<td>{{ d.actor }}</td><td>{{ d.first_seen.strftime('%Y-%m-%d %H:%M') }}</td><td>{{ d.event_count }}</td><td>{{ d.evidence }}</td></tr>{% endfor %}</table>
{% else %}<p>No detections.</p>{% endif %}
<h2>Data quality</h2>
<table><tr><th>Check</th><th>Blocking</th><th>Result</th></tr>
{% for c in quality %}<tr><td>{{ c.check }}{% if c.note %} <span class="muted">({{ c.note }})</span>{% endif %}</td><td>{{ "yes" if c.blocking else "no" }}</td>
<td class="{{ 'pass' if c.passed else 'fail' }}">{{ "passed" if c.passed else c.failing_rows ~ " failing rows" }}</td></tr>{% endfor %}</table>
{% if ingest.quarantine %}<h2>Quarantined files</h2><table><tr><th>File</th><th>Reason</th></tr>
{% for q in ingest.quarantine %}<tr><td><code>{{ q.file }}</code></td><td>{{ q.reason }}</td></tr>{% endfor %}</table>{% endif %}
<h2>Busiest identities</h2>
<table><tr><th>Account</th><th>Identity</th><th>Type</th><th>API calls</th><th>Failed</th><th>Distinct IPs</th></tr>
{% for r in top %}<tr><td><code>{{ r[0] }}</code></td><td>{{ r[1] }}</td><td>{{ r[2] }}</td><td>{{ r[3] }}</td><td>{{ r[4] }}</td><td>{{ r[5] }}</td></tr>{% endfor %}</table>
</main></body></html>"""


def render(path: Path, **ctx) -> None:
    env = Environment(autoescape=select_autoescape(default=True))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(env.from_string(TEMPLATE).render(**ctx))
