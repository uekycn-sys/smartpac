package rewrite

import "testing"

func TestRewriteJSLocation(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "window.location read",
			in:   `const u = window.location.href;`,
			want: `const u = (window.__lp_loc__||window.location).href;`,
		},
		{
			name: "window.location assign",
			in:   `window.location = "https://example.com";`,
			want: `(window.__lp_loc__||window.location).href = "https://example.com";`,
		},
		{
			name: "window.location equality not rewritten as href",
			in:   `if (window.location == target) {}`,
			want: `if ((window.__lp_loc__||window.location) == target) {}`,
		},
		{
			name: "bracket window location read",
			in:   `const h = window['location'].host;`,
			want: `const h = (window.__lp_loc__||window.location).host;`,
		},
		{
			name: "bracket window location assign",
			in:   `window["location"] = "/next";`,
			want: `(window.__lp_loc__||window.location).href = "/next";`,
		},
		{
			name: "bare location dot prop",
			in:   `return location.hostname;`,
			want: `return (window.__lp_loc__||location).hostname;`,
		},
		{
			name: "bare location bracket prop",
			in:   `return location['pathname'];`,
			want: `return (window.__lp_loc__||location)['pathname'];`,
		},
		{
			name: "rhs location alias",
			in:   `const loc = location;`,
			want: `const loc = (window.__lp_loc__||location);`,
		},
		{
			name: "declaration skipped",
			in:   `let location = "abc";`,
			want: `let location = "abc";`,
		},
		{
			name: "nested property skipped",
			in:   `const x = obj.location.href;`,
			want: `const x = obj.location.href;`,
		},
		{
			name: "string literal skipped",
			in:   `const s = "window.location.href";`,
			want: `const s = "window.location.href";`,
		},
		{
			name: "line comment skipped",
			in:   "// window.location.href\nconst ok = 1;",
			want: "// window.location.href\nconst ok = 1;",
		},
		{
			name: "block comment skipped",
			in:   `/* location.host */ const ok = 1;`,
			want: `/* location.host */ const ok = 1;`,
		},
		{
			name: "regex literal skipped",
			in:   `const re = /location\.host/;`,
			want: `const re = /location\.host/;`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := RewriteJSLocation(tc.in)
			if got != tc.want {
				t.Fatalf("RewriteJSLocation(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
			}
		})
	}
}