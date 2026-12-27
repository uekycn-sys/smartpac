package rewrite

import (
	"strings"
	"unicode"
)

var locationRoots = map[string]struct{}{
	"window":     {},
	"document":   {},
	"self":       {},
	"globalThis": {},
}

var locationProps = map[string]struct{}{
	"href":            {},
	"origin":          {},
	"protocol":        {},
	"host":            {},
	"hostname":        {},
	"port":            {},
	"pathname":        {},
	"search":          {},
	"hash":            {},
	"assign":          {},
	"replace":         {},
	"reload":          {},
	"toString":        {},
	"ancestorOrigins": {},
}

var declKeywords = map[string]struct{}{
	"var":      {},
	"let":      {},
	"const":    {},
	"function": {},
	"class":    {},
}

// RewriteJSLocation rewrites standard DOM location references in JS source to
// window.__lp_loc__ while skipping strings, comments, regex literals, and
// unrelated property accesses.
func RewriteJSLocation(src string) string {
	if !strings.Contains(src, "location") {
		return src
	}

	var b strings.Builder
	b.Grow(len(src) + 64)

	n := len(src)
	i := 0
	prevWord := ""
	prevByte := byte(0)

	skipSpaces := func(pos int) int {
		for pos < n {
			c := src[pos]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				pos++
				continue
			}
			break
		}
		return pos
	}

	readIdent := func(pos int) (string, int) {
		end := pos
		for end < n && isJSIdentPart(src[end]) {
			end++
		}
		return src[pos:end], end
	}

	for i < n {
		ch := src[i]

		// Line comment
		if ch == '/' && i+1 < n && src[i+1] == '/' {
			end := i + 2
			for end < n && src[end] != '\n' {
				end++
			}
			b.WriteString(src[i:end])
			i = end
			continue
		}

		// Block comment
		if ch == '/' && i+1 < n && src[i+1] == '*' {
			end := i + 2
			for end+1 < n && !(src[end] == '*' && src[end+1] == '/') {
				end++
			}
			if end+1 < n {
				end += 2
			} else {
				end = n
			}
			b.WriteString(src[i:end])
			i = end
			continue
		}

		// Single/double/template quoted string literal
		if ch == '\'' || ch == '"' || ch == '`' {
			quote := ch
			end := i + 1
			for end < n {
				if src[end] == '\\' && end+1 < n {
					end += 2
					continue
				}
				if src[end] == quote {
					end++
					break
				}
				end++
			}
			b.WriteString(src[i:end])
			i = end
			prevWord = ""
			prevByte = quote
			continue
		}

		// Regex literal heuristic
		if ch == '/' && canStartRegex(prevByte, prevWord) {
			end := i + 1
			inClass := false
			for end < n {
				c := src[end]
				if c == '\\' && end+1 < n {
					end += 2
					continue
				}
				if c == '[' {
					inClass = true
				} else if c == ']' {
					inClass = false
				} else if c == '/' && !inClass {
					end++
					for end < n && isJSIdentPart(src[end]) {
						end++
					}
					break
				} else if c == '\n' {
					break
				}
				end++
			}
			b.WriteString(src[i:end])
			i = end
			prevWord = ""
			prevByte = '/'
			continue
		}

		// Identifier
		if isJSIdentStart(ch) {
			word, end := readIdent(i)

			// Case 1: (window|document|self|globalThis).location or ["location"]
			if _, isRoot := locationRoots[word]; isRoot && prevByte != '.' {
				p1 := skipSpaces(end)
				if p1 < n && src[p1] == '.' {
					p2 := skipSpaces(p1 + 1)
					if p2 < n && isJSIdentStart(src[p2]) {
						prop, pEnd := readIdent(p2)
						if prop == "location" {
							after := skipSpaces(pEnd)
							if isSingleAssign(src, after) {
								b.WriteString("(window.__lp_loc__||window.location).href")
							} else {
								b.WriteString("(window.__lp_loc__||window.location)")
							}
							i = pEnd
							prevWord = "location"
							prevByte = 'a'
							continue
						}
					}
				} else if p1 < n && src[p1] == '[' {
					if prop, pEnd, ok := readBracketStringProp(src, p1+1, n, skipSpaces); ok && prop == "location" {
						after := skipSpaces(pEnd)
						if isSingleAssign(src, after) {
							b.WriteString("(window.__lp_loc__||window.location).href")
						} else {
							b.WriteString("(window.__lp_loc__||window.location)")
						}
						i = pEnd
						prevWord = "location"
						prevByte = 'a'
						continue
					}
				}
			}

			// Case 2: bare location.<knownProp>, location['<knownProp>'], or RHS assignment/destructuring
			if word == "location" && prevByte != '.' {
				if _, isDecl := declKeywords[prevWord]; !isDecl {
					p1 := skipSpaces(end)
					if p1 < n && src[p1] == '.' {
						p2 := skipSpaces(p1 + 1)
						if p2 < n && isJSIdentStart(src[p2]) {
							prop, _ := readIdent(p2)
							if _, ok := locationProps[prop]; ok {
								b.WriteString("(window.__lp_loc__||location)")
								i = end
								prevWord = "location"
								prevByte = 'a'
								continue
							}
						}
					} else if p1 < n && src[p1] == '[' {
						if prop, _, ok := readBracketStringProp(src, p1+1, n, skipSpaces); ok {
							if _, known := locationProps[prop]; known {
								b.WriteString("(window.__lp_loc__||location)")
								i = end
								prevWord = "location"
								prevByte = 'a'
								continue
							}
						}
					} else if prevByte == '=' && isLocationRHSBoundary(src, p1, n) {
						b.WriteString("(window.__lp_loc__||location)")
						i = end
						prevWord = "location"
						prevByte = 'a'
						continue
					}
				}
			}

			b.WriteString(word)
			i = end
			prevWord = word
			prevByte = word[len(word)-1]
			continue
		}

		b.WriteByte(ch)
		if ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' {
			prevByte = ch
			prevWord = ""
		}
		i++
	}

	return b.String()
}

func readBracketStringProp(src string, pos, n int, skipSpaces func(int) int) (string, int, bool) {
	pos = skipSpaces(pos)
	if pos >= n || (src[pos] != '\'' && src[pos] != '"') {
		return "", 0, false
	}
	quote := src[pos]
	start := pos + 1
	end := start
	for end < n && src[end] != quote {
		if src[end] == '\\' {
			return "", 0, false
		}
		end++
	}
	if end >= n {
		return "", 0, false
	}
	closeBracket := skipSpaces(end + 1)
	if closeBracket >= n || src[closeBracket] != ']' {
		return "", 0, false
	}
	return src[start:end], closeBracket + 1, true
}

func isLocationRHSBoundary(src string, pos, n int) bool {
	if pos >= n {
		return true
	}
	switch src[pos] {
	case ';', ',', ')', '}', '|', '&', '?':
		return true
	}
	return false
}

func isSingleAssign(src string, pos int) bool {
	if pos >= len(src) || src[pos] != '=' {
		return false
	}
	if pos+1 < len(src) && (src[pos+1] == '=' || src[pos+1] == '>') {
		return false
	}
	return true
}

func canStartRegex(prevByte byte, prevWord string) bool {
	switch prevWord {
	case "return", "throw", "case", "in", "of", "typeof", "void", "delete", "new", "yield", "await":
		return true
	}
	switch prevByte {
	case 0, '(', '[', '{', ',', ';', ':', '?', '=', '!', '&', '|', '^', '~', '+', '-', '*', '%', '<', '>':
		return true
	}
	return false
}

func isJSIdentStart(c byte) bool {
	return c == '_' || c == '$' || unicode.IsLetter(rune(c))
}

func isJSIdentPart(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') || unicode.IsLetter(rune(c))
}