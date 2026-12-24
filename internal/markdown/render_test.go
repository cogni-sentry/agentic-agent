package markdown

import (
	"strings"
	"testing"
)

func TestRenderGFMAndDropsUnsafeHTML(t *testing.T) {
	rendered, err := Render("# 标题\n\n| 工具 | 说明 |\n|---|---|\n| Read | 读取 |\n\n<script>alert(1)</script>")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rendered, "<h1") || !strings.Contains(rendered, "<table>") {
		t.Fatalf("rendered Markdown missing GFM output: %s", rendered)
	}
	if strings.Contains(rendered, "<script>") {
		t.Fatalf("unsafe raw HTML was rendered: %s", rendered)
	}
}

func TestRenderStructuresSkillFrontmatter(t *testing.T) {
	rendered, err := Render("---\nname: review-agent\ndescription: \"Review <unsafe> changes\"\ntools:\n  - Read\n  - Bash\n---\n\n# Review Agent\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rendered, "<h2") || strings.Contains(rendered, "<unsafe>") {
		t.Fatalf("frontmatter rendered as Markdown or unsafe HTML: %s", rendered)
	}
	for _, expected := range []string{
		`class="frontmatter-card"`,
		"<dt>name</dt><dd>review-agent</dd>",
		"Review &lt;unsafe&gt; changes",
		"Read, Bash",
		"<h1",
	} {
		if !strings.Contains(rendered, expected) {
			t.Fatalf("rendered frontmatter missing %q: %s", expected, rendered)
		}
	}
}
