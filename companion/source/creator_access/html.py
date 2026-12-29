"""Offline, accessible snapshot rendered from enumerated states only."""

from html import escape

from .state import LABELS, STATES

STYLE = """
*{box-sizing:border-box}body{margin:0;color:#142f32;background:#f6f5ef;font:16px/1.48 system-ui,sans-serif}
main{width:min(1100px,91vw);margin:auto;padding:35px 0}header,footer,.mast,.row{display:flex;justify-content:space-between;gap:16px;align-items:center}
header{border-bottom:1px solid #adbab4;padding-bottom:15px}
.brand,.label,summary{font-weight:700;letter-spacing:.08em;text-transform:uppercase;font-size:12px}
.brand{display:flex;align-items:center;gap:9px}.muted,time{font-size:13px;color:#526662}
h1,h2,h3,p{margin:0}h1{font:normal clamp(40px,5vw,64px)/1.1 Georgia,serif;letter-spacing:-.04em}
.mast{margin:42px 0 25px}.lede{margin-top:10px;color:#425755;max-width:65ch}
.notice{background:#f4e9cd;border-left:4px solid #ac620c;padding:15px 20px;margin-bottom:26px}
.notice strong{display:block;color:#744209}.notice p{font-size:15px;margin-top:4px}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
article{display:flex;flex-direction:column;background:#fff;border:1px solid #d6ded7;padding:22px;border-radius:12px}
h2{font-size:23px;letter-spacing:-.04em}.tag{font-size:12px;background:#eef3ef;color:#37534b;padding:4px 9px;border-radius:30px}
dl{margin:12px 0 0}dt{color:#526662;font-size:13px;border-top:1px solid #e2e6df;margin-top:16px;padding-top:13px}
dd{margin:4px 0;font-size:15px;font-weight:600}dd small{font-size:12px;color:#526662;font-weight:400;display:block;padding-left:16px;margin-top:4px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#91a09a;margin:0 8px 1px 0}
.good{background:#217661}.warn{background:#b36b13}.bad{background:#ad4034}
details{margin-top:auto;padding-top:20px}summary{color:#18625b;cursor:pointer;letter-spacing:.04em}
summary:focus-visible{outline:3px solid #147269;outline-offset:5px}
li{font-size:14px;margin-top:10px}ul{padding-left:18px}footer{margin-top:26px;padding-top:16px;border-top:1px solid #c6cec6}
.hold{margin:12px 0;color:#923528;font-weight:bold}
@media(max-width:860px){.grid{grid-template-columns:1fr}.mast{margin:30px 0 20px}header,footer{align-items:flex-start;flex-direction:column;gap:6px}main{padding:20px 0}}
@media print{main{width:100%}body{background:white}.grid{grid-template-columns:repeat(3,1fr)}article{padding:10px;break-inside:avoid}details>ul{display:block}*{print-color-adjust:exact}}
"""


def dashboard(data, demo=False):
    rows = data["platforms"]
    down = all((d["cloud"] or {}).get("state") == "startup" for d in rows.values())
    cards = []
    labels = {"instagram": "Creator", "threads": "Linked", "tiktok": "Personal"}
    for site, d in rows.items():
        dl = []
        tips = []
        for key, name in (
            ("cloud", "ChatGPT cloud browser"),
            ("browser", "Agents API browser"),
            ("meta", "Meta API"),
        ):
            row = d.get(key)
            when = ""
            status = ""
            if key not in d:
                title = "Outside this setup"
            elif not row:
                title = "Not checked"
            else:
                state = row["state"]
                title = STATES[state]
                if row["stale"]:
                    title = "Stale · " + title
                    tips.append(name + " · Check again before relying on this result.")
                else:
                    if state in {"connected", "renewed", "observed"}:
                        status = "good"
                    elif state in {"blocked", "wrong_account", "api_denied", "expired"}:
                        status = "bad"
                    elif state not in {"idle", "unset", "unknown"}:
                        status = "warn"
                    if not (down and key == "cloud"):
                        tips.append(name + " · " + row["next"])
                when = "<small>" + escape(row["time"]) + "</small>"
                if row["previous"] and row["previous"] != state:
                    when += "<small>Previously · " + escape(STATES[row["previous"]]) + "</small>"
            dl.append(
                f'<dt>{name}</dt><dd><span aria-hidden="true" class="dot {status}"></span>{escape(title)}{when}</dd>'
            )
        if d["last_browser_evidence"] and (d["browser"] or {}).get("state") == "idle":
            obs = d["last_browser_evidence"]
            tips.append("Last browser evidence · " + STATES[obs["state"]] + " · " + obs["time"])
        alerts = ""
        if d["hold"]:
            alerts += '<p class="hold">On hold · ' + escape(STATES[d["hold"]]) + "</p>"
            tips = ["Review account security directly on the platform before proceeding."]
        if d["unresolved"]:
            alerts += f'<p class="hold">Unconfirmed operations · {int(d["unresolved"])}</p>'
            tips.insert(0, "Check each outcome on the platform before any retry.")
        if not tips:
            tips.append("Record a fresh observation to establish the current login state.")
        items = "".join("<li>" + escape(t) + "</li>" for t in tips)
        cards.append(f"""<article><div class="row"><h2>{LABELS[site]}</h2><span class="tag">{labels[site]}</span></div>
        {alerts}<dl>{"".join(dl)}</dl><details><summary>Next steps</summary><ul>{items}</ul></details></article>""")
    notice = (
        """<section class="notice" aria-label="Shared browser issue"><strong>Cloud browser unavailable</strong>
    <p>The browser tool failed before any site opened. Sign-in status is unknown on all three sites. Check the browser connection first.</p></section>"""
        if down
        else ""
    )
    heading = "Simulated recovery" if demo else "Sign-in report"
    intro = (
        "Example only. No real accounts were checked. A failed cloud startup, separate API sessions and a blocked duplicate are shown below."
        if demo
        else "Each connection has its own sign-in state. Open a platform’s next steps to see what needs attention."
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
    <title>Creator access · {heading}</title><style>{STYLE}</style></head><body><main>
    <header><div class="brand"><svg width="27" height="27" viewBox="0 0 28 28" fill="none" aria-hidden="true"><rect width="28" height="28" rx="8" fill="#16594f"/><path d="M4 15H9L12 8L16 20L19 13H24" stroke="#edfcd5" stroke-width="2" stroke-linejoin="round"/></svg>Creator access</div><time>{escape(data["as_of"])}</time></header>
    <div class="mast"><div><h1>{heading}</h1><p class="lede">{intro}</p></div></div>
    {notice}<section class="grid" aria-label="Platforms">{"".join(cards)}</section>
    <footer class="muted"><span>Private snapshot · Times shown in Pacific time</span><span>Read only · No social actions</span></footer>
    </main></body></html>"""
