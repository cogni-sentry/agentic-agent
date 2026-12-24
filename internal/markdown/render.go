package markdown

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"gopkg.in/yaml.v3"
)

var renderer = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
)

// Render converts Markdown to HTML without enabling raw HTML passthrough.
func Render(source string) (string, error) {
	frontmatter, body := splitFrontmatter(source)
	var output bytes.Buffer
	if frontmatter != "" {
		output.WriteString(renderFrontmatter(frontmatter))
	}
	if err := renderer.Convert([]byte(body), &output); err != nil {
		return "", err
	}
	return output.String(), nil
}

func splitFrontmatter(source string) (string, string) {
	source = strings.TrimPrefix(strings.ReplaceAll(source, "\r\n", "\n"), "\ufeff")
	if !strings.HasPrefix(source, "---\n") {
		return "", source
	}
	rest := source[4:]
	end := strings.Index(rest, "\n---")
	if end < 0 {
		return "", source
	}
	after := rest[end+4:]
	if after != "" && !strings.HasPrefix(after, "\n") {
		return "", source
	}
	return rest[:end], strings.TrimPrefix(after, "\n")
}

func renderFrontmatter(raw string) string {
	var values map[string]any
	if err := yaml.Unmarshal([]byte(raw), &values); err != nil {
		return `<section class="frontmatter-card"><div class="frontmatter-title">文档元数据</div><pre>` +
			html.EscapeString(strings.TrimSpace(raw)) + `</pre></section>`
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		rank := func(value string) int {
			switch value {
			case "name":
				return 0
			case "description":
				return 1
			default:
				return 2
			}
		}
		if rank(keys[i]) != rank(keys[j]) {
			return rank(keys[i]) < rank(keys[j])
		}
		return keys[i] < keys[j]
	})
	var output strings.Builder
	output.WriteString(`<section class="frontmatter-card"><div class="frontmatter-title">文档元数据</div><dl class="frontmatter-grid">`)
	for _, key := range keys {
		output.WriteString(`<div><dt>`)
		output.WriteString(html.EscapeString(key))
		output.WriteString(`</dt><dd>`)
		output.WriteString(html.EscapeString(frontmatterValue(values[key])))
		output.WriteString(`</dd></div>`)
	}
	output.WriteString(`</dl></section>`)
	return output.String()
}

func frontmatterValue(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	if items, ok := value.([]any); ok {
		values := make([]string, 0, len(items))
		for _, item := range items {
			values = append(values, frontmatterValue(item))
		}
		return strings.Join(values, ", ")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}
