package windsurf

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

var galleryKeys = []string{"devin.marketplaceExtensionGalleryServiceURL", "devin.marketplaceExtensionGalleryItemURL",
	"extensions.gallery.serviceUrl", "extensions.gallery.itemUrl"}

// readSystem reads the system.json an administrator installs.
func readSystem(s *scaffold.Sink) {
	root := object(s, parse.JSON)
	if root == nil {
		return
	}
	vs := members(root, "proxy", "url")
	for _, v := range root.All("proxy") {
		switch v.Kind {
		case parse.Map:
			s.Unknown(v, "/proxy", []string{"mode", "url", "no_proxy", "gzip"}, "")
		case parse.Null:
		default:
			s.Shape(v, "/proxy", "map")
			vs = append(vs, found{v, "/proxy"})
		}
	}
	for _, v := range vs {
		if v.n.Kind != parse.String {
			s.Shape(v.n, v.ptr, "string")
			continue
		}
		proxyCredential(s, v)
	}
	s.Unknown(root, "", []string{"enterprise_host", "account_id", "proxy", "proxy.mode", "proxy.url", "proxy.no_proxy",
		"proxy.gzip"}, "")
}

// host is the host of a URL, without whatever user information it carries; ""
// when it cannot be told apart from that information.
func host(raw string) string {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(raw), "://")
	if !ok {
		scheme, rest = "http", scheme
	}
	authority, _, _ := strings.Cut(rest, "/")
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	} else if strings.ContainsRune(rest, '@') {
		return ""
	}
	return mcpconf.Short(mcpconf.SplitURL(scheme + "://" + authority).Host)
}

// proxyCredential records the user information a proxy URL carries. The URL is
// never copied.
func proxyCredential(s *scaffold.Sink, v found) {
	raw := v.n.Value
	p, placed := mcpconf.FindPlaceholder(raw)
	at := strings.LastIndexByte(raw, '@')
	if !placed && at < 0 {
		if mcpconf.IsReference(raw) {
			s.Add(mcpconf.Cred(s.Ctx, model.PlaceEnvReference, v.ptr, "proxy.url", mcpconf.Placeholder{}, v.n.Line))
		}
		return
	}
	if !placed {
		_, userinfo, ok := strings.Cut(raw[:at], "://")
		if !ok {
			userinfo = raw[:at]
		}
		p = mcpconf.Placeholder{Length: model.LengthClassOf(len(userinfo))}
	}
	key := "proxy.url"
	if h := host(raw); h != "" {
		key += " " + h
	}
	s.Add(mcpconf.Cred(s.Ctx, model.PlaceConfigLiteral, v.ptr, key, p, v.n.Line))
}

// readSettings reads only which extension gallery the editor uses, and names
// the other settings of the product.
func readSettings(s *scaffold.Sink) {
	root := object(s, parse.JSON5)
	if root == nil {
		return
	}
	c := userContext(s)
	var lines, other []string
	for _, e := range root.Entries {
		if !slices.Contains(galleryKeys, e.Key) {
			if strings.HasPrefix(e.Key, "windsurf.") || strings.HasPrefix(e.Key, "devin.") || strings.HasPrefix(e.Key, "cascade.") {
				other = append(other, e.Key)
			}
			continue
		}
		h := ""
		if e.Value.Kind == parse.String {
			if strings.TrimSpace(e.Value.Value) == "" {
				continue
			}
			h = host(e.Value.Value)
		} else {
			if e.Value.Kind == parse.Null {
				continue
			}
			s.Shape(e.Value, "/"+parse.EscapePointer(e.Key), "string")
		}
		if h == "" {
			h = "?"
		}
		lines = append(lines, e.Key+" "+h)
	}
	s.UnknownNames(root, "", other)
	if len(lines) == 0 {
		return
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	lines = kept(s, lines, "gallery settings")
	s.Mode(c, s.Scope(), model.ModeExtensionGallery, strings.Join(lines, "\n"))
}
