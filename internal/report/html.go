package report

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/safeout"
)

// style is the report's only stylesheet. The CSP allows exactly this block by
// its hash, so any other style, script or load is refused by the browser.
const style = `
:root{--ink:#16202a;--muted:#5b6670;--line:#d6dbe0;--bg:#fbfaf7;--quote:#f1efe9;--crit:#9b1c1c;--high:#a85a00}
*{box-sizing:border-box}
body{margin:0 auto;max-width:72rem;padding:2rem 1.5rem 4rem;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);background:var(--bg)}
h1{font-size:1.7rem;margin:0 0 .4rem}
h2{font-size:1.2rem;margin:2.2rem 0 .6rem;padding-bottom:.25rem;border-bottom:1px solid var(--line)}
h3{font-size:1rem;margin:1.6rem 0 .3rem;font-family:ui-monospace,"SF Mono",Menlo,monospace}
p.notice{margin:.2rem 0 1rem;padding:.5rem .75rem;border-left:3px solid var(--high);background:var(--quote);color:var(--muted)}
table{border-collapse:collapse;width:100%;margin:.5rem 0;font-size:.9rem}
th,td{text-align:left;vertical-align:top;padding:.35rem .5rem;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600}
code.q{font:.85em ui-monospace,"SF Mono",Menlo,monospace;background:var(--quote);padding:.05rem .3rem;border-radius:3px;overflow-wrap:anywhere}
code.q .w{white-space:nowrap}
p.label{margin:.6rem 0 0;font-size:.75rem;letter-spacing:.04em;text-transform:uppercase;color:var(--muted)}
pre.evidence{margin:.2rem 0 .6rem;padding:.6rem .8rem;background:var(--quote);border:1px solid var(--line);border-radius:4px;white-space:pre-wrap;overflow-wrap:anywhere;font:.85rem/1.45 ui-monospace,"SF Mono",Menlo,monospace}
ol li,ul li{margin:.25rem 0}
strong{color:var(--crit)}
@media print{body{max-width:none;padding:0;background:#fff;font-size:11pt}h2{break-after:avoid}pre.evidence,tr{break-inside:avoid}}
`

// cspHash is the CSP source for the style block.
func cspHash() string {
	sum := sha256.Sum256([]byte(style))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// HTML is report.html: one self-contained file with no scripts, forms or
// remote loads, readable offline and printable to PDF.
func HTML(s Snapshot, d *Diff, cat *catalog.Catalog) []byte {
	return writeHTML(newView(s, cat).document(d))
}

func writeHTML(doc []block) []byte {
	var o strings.Builder
	o.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	o.WriteString(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ` + cspHash() +
		`; img-src data:; base-uri 'none'; form-action 'none'">` + "\n")
	o.WriteString("<meta name=\"referrer\" content=\"no-referrer\">\n")
	o.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	for _, bl := range doc {
		if t, ok := bl.(title); ok {
			o.WriteString("<title>Agent census: " + safeout.HTML(t.org) + "</title>\n")
		}
	}
	o.WriteString("<style>" + style + "</style>\n</head>\n<body>\n")
	first := true
	for _, bl := range doc {
		switch x := bl.(type) {
		case title:
			o.WriteString("<h1>Agent census: " + safeout.HTML(x.org) + "</h1>\n")
		case heading:
			tag := "h" + itoa(x.level)
			o.WriteString("<" + tag + ">" + htmlSegs(x.segs) + "</" + tag + ">\n")
		case para:
			if first && len(x) == 1 && x[0].s == notice {
				o.WriteString(`<p class="notice">` + html.EscapeString(notice) + "</p>\n")
				first = false
				continue
			}
			o.WriteString("<p>" + htmlSegs(x) + "</p>\n")
		case list:
			tag := "ul"
			if x.ordered {
				tag = "ol"
			}
			o.WriteString("<" + tag + ">\n")
			for _, it := range x.items {
				o.WriteString("<li>" + htmlSegs(it) + "</li>\n")
			}
			o.WriteString("</" + tag + ">\n")
		case table:
			o.WriteString("<table>\n")
			if strings.Join(x.head, "") != "" {
				o.WriteString("<thead><tr>")
				for _, h := range x.head {
					o.WriteString("<th>" + html.EscapeString(h) + "</th>")
				}
				o.WriteString("</tr></thead>\n")
			}
			o.WriteString("<tbody>\n")
			for _, r := range x.rows {
				o.WriteString("<tr>")
				for i := range x.head {
					o.WriteString("<td>")
					if i < len(r) {
						o.WriteString(htmlSegs(r[i]))
					}
					o.WriteString("</td>")
				}
				o.WriteString("</tr>\n")
			}
			o.WriteString("</tbody>\n</table>\n")
		case evidence:
			o.WriteString(`<p class="label">file content, quoted</p>` + "\n" +
				`<pre class="evidence" data-kind="quoted">` + safeout.HTMLLines(x.t) + "</pre>\n")
		}
	}
	o.WriteString("</body>\n</html>\n")
	return []byte(o.String())
}

func htmlSegs(segs []seg) string {
	var o strings.Builder
	for _, s := range segs {
		switch s.kind {
		case plain:
			o.WriteString(html.EscapeString(s.s))
		case strong:
			o.WriteString("<strong>" + html.EscapeString(s.s) + "</strong>")
		case quoted:
			if s.t.IsZero() {
				o.WriteString("(empty)")
				continue
			}
			o.WriteString(`<code class="q">` + safeout.HTMLWrap(s.t) + "</code>")
		}
	}
	return o.String()
}
