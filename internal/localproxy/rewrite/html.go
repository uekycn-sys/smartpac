package rewrite

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"net/url"
	"strings"

	"golang.org/x/net/html"
	"github.com/uekycn-sys/smartpac/internal/localproxy/domainmap"
)

//go:embed hook.js
var HookJS []byte

func RewriteHTML(body []byte, current *url.URL, reg *domainmap.Registry, injectHook bool) ([]byte, error) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return body, err
	}

	var head *html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "head" && head == nil {
				head = n
			}
			rewriteElement(n, current, reg)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	if head != nil {
		injectIntoHead(head, reg, injectHook)
	}

	var buf bytes.Buffer
	if err := html.Render(&buf, doc); err != nil {
		return body, err
	}
	return buf.Bytes(), nil
}

func rewriteElement(n *html.Node, current *url.URL, reg *domainmap.Registry) {
	var urlAttrs []string
	var srcsetAttrs []string
	switch n.Data {
	case "a", "link", "area", "base":
		urlAttrs = []string{"href"}
	case "script":
		urlAttrs = []string{"src"}
		removeAttr(n, "integrity")
	case "img":
		urlAttrs = []string{"src"}
		srcsetAttrs = []string{"srcset"}
	case "source":
		urlAttrs = []string{"src"}
		srcsetAttrs = []string{"srcset"}
	case "form":
		urlAttrs = []string{"action"}
	case "iframe", "audio", "embed":
		urlAttrs = []string{"src"}
	case "video":
		urlAttrs = []string{"src", "poster"}
	case "object":
		urlAttrs = []string{"data"}
	case "meta":
		rewriteMetaRefresh(n, current, reg)
	}
	if n.Data == "link" {
		removeAttr(n, "integrity")
	}

	for i := range n.Attr {
		key := strings.ToLower(n.Attr[i].Key)
		if key == "style" {
			n.Attr[i].Val = RewriteCSS(n.Attr[i].Val, current, reg)
			continue
		}
		for _, attr := range urlAttrs {
			if key == attr {
				n.Attr[i].Val = reg.RewriteURL(n.Attr[i].Val, current)
			}
		}
		for _, attr := range srcsetAttrs {
			if key == attr {
				n.Attr[i].Val = rewriteSrcset(n.Attr[i].Val, current, reg)
			}
		}
	}

	if n.Data == "style" && n.FirstChild != nil && n.FirstChild.Type == html.TextNode {
		n.FirstChild.Data = RewriteCSS(n.FirstChild.Data, current, reg)
	}
	if n.Data == "script" && n.FirstChild != nil && n.FirstChild.Type == html.TextNode {
		t := strings.ToLower(getAttr(n, "type"))
		if t == "" || strings.Contains(t, "javascript") || t == "module" {
			n.FirstChild.Data = RewriteJS(n.FirstChild.Data, current, reg)
		}
	}
}

func rewriteSrcset(val string, current *url.URL, reg *domainmap.Registry) string {
	parts := strings.Split(val, ",")
	for i, part := range parts {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		fields[0] = reg.RewriteURL(fields[0], current)
		parts[i] = strings.Join(fields, " ")
	}
	return strings.Join(parts, ", ")
}

func rewriteMetaRefresh(n *html.Node, current *url.URL, reg *domainmap.Registry) {
	if !strings.EqualFold(getAttr(n, "http-equiv"), "refresh") {
		return
	}
	for i := range n.Attr {
		if !strings.EqualFold(n.Attr[i].Key, "content") {
			continue
		}
		val := n.Attr[i].Val
		lower := strings.ToLower(val)
		if idx := strings.Index(lower, "url="); idx >= 0 {
			prefix := val[:idx+4]
			rawURL := strings.TrimSpace(val[idx+4:])
			n.Attr[i].Val = prefix + reg.RewriteURL(rawURL, current)
		}
	}
}

func injectIntoHead(head *html.Node, reg *domainmap.Registry, injectHook bool) {
	if !injectHook {
		return
	}
	first := head.FirstChild

	primaryOrigin := ""
	if p := reg.Primary(); p != nil {
		primaryOrigin = p.Scheme + "://" + p.Host
	}
	primaryJSON, _ := json.Marshal(primaryOrigin)
	baseJSON, _ := json.Marshal(reg.LocalBase())
	mapJSON, _ := json.Marshal(reg.Snapshot())
	boot := &html.Node{
		Type: html.ElementNode,
		Data: "script",
	}
	boot.AppendChild(&html.Node{
		Type: html.TextNode,
		Data: "window.__LP_PRIMARY__=" + string(primaryJSON) + ";window.__LP_BASE__=" + string(baseJSON) + ";window.__LP_MAP__=" + string(mapJSON) + ";",
	})
	head.InsertBefore(boot, first)

	hook := &html.Node{
		Type: html.ElementNode,
		Data: "script",
		Attr: []html.Attribute{
			{Key: "src", Val: "/__localproxy__/hook.js"},
		},
	}
	head.InsertBefore(hook, first)
}

func getAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func removeAttr(n *html.Node, key string) {
	out := n.Attr[:0]
	for _, a := range n.Attr {
		if !strings.EqualFold(a.Key, key) {
			out = append(out, a)
		}
	}
	n.Attr = out
}