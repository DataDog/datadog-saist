package agents

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DataDog/datadog-saist/internal/model/api"
)

//go:embed *.md
var EmbeddedAgentRules embed.FS

// languageGlobs maps the language token in a rule filename (the second segment
// of `datadog-{language}-{rule}.md`) to the file globs the rule should match.
var languageGlobs = map[string][]string{
	"go":         {"**/*.go"},
	"java":       {"**/*.java"},
	"python":     {"**/*.py"},
	"csharp":     {"**/*.cs"},
	"javascript": {"**/*.js", "**/*.jsx", "**/*.mjs"},
	"typescript": {"**/*.ts", "**/*.tsx", "**/*.mts", "**/*.cts"},
	"kotlin":     {"**/*.kt", "**/*.kts"},
	"php":        {"**/*.php", "**/*.phtml", "**/*.php3", "**/*.php4", "**/*.php5"},
	"ruby":       {"**/*.rb"},
	"rust":       {"**/*.rs"},
	"elixir":     {"**/*.ex", "**/*.exs"},
	"swift":      {"**/*.swift"},
	"dart":       {"**/*.dart"},
	"cpp":        {"**/*.cc", "**/*.cpp", "**/*.cxx", "**/*.c++", "**/*.hh", "**/*.hpp", "**/*.hxx", "**/*.h++"},
}

// LoadLocalRules returns one api.AiPrompt per embedded *.md file in this
// package. The filename (without extension) is converted to a rule ID by
// replacing the first dash with a slash: "datadog-go-sqli.md" -> "datadog/go-sqli".
// When the language token in the filename maps to a known glob, the rule is
// scoped to that language; otherwise it falls back to "**/*".
func LoadLocalRules() ([]api.AiPrompt, error) {
	entries, err := fs.ReadDir(EmbeddedAgentRules, ".")
	if err != nil {
		return nil, fmt.Errorf("reading embedded agent rules: %w", err)
	}
	var rules []api.AiPrompt
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".md") {
			continue
		}
		content, err := EmbeddedAgentRules.ReadFile(entry.Name())
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", entry.Name(), err)
		}
		rules = append(rules, localRule(entry.Name(), content))
	}
	return rules, nil
}

var localPromptFilename = regexp.MustCompile(`^datadog-[a-z]+-[a-z0-9][a-z0-9_-]*\.md$`)

// LoadLocalRule loads one explicit Markdown file with the same metadata as its
// embedded counterpart. An expected digest pins the exact bytes being parsed.
func LoadLocalRule(path, expectedSHA256 string) (api.AiPrompt, error) {
	filename := filepath.Base(path)
	if !localPromptFilename.MatchString(filename) {
		return api.AiPrompt{}, fmt.Errorf("local prompt filename must be datadog-<language>-<rule>.md: %q", filename)
	}
	content, err := os.ReadFile(path) // #nosec G304 -- The caller explicitly selects a local CLI rule file.
	if err != nil {
		return api.AiPrompt{}, fmt.Errorf("reading local prompt: %w", err)
	}
	if len(content) == 0 {
		return api.AiPrompt{}, fmt.Errorf("local prompt is empty: %q", filename)
	}
	if expectedSHA256 != "" && !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(content)), expectedSHA256) {
		return api.AiPrompt{}, fmt.Errorf("local prompt SHA-256 does not match the expected digest: %q", filename)
	}
	return localRule(filename, content), nil
}

func localRule(filename string, content []byte) api.AiPrompt {
	name := strings.TrimSuffix(filename, ".md")
	return api.AiPrompt{
		ID:       strings.Replace(name, "-", "/", 1),
		Content:  string(content),
		Globs:    globsForFilename(name),
		Severity: api.SeverityError,
		Category: api.CategorySecurity,
	}
}

func globsForFilename(name string) []string {
	parts := strings.SplitN(name, "-", 3)
	if len(parts) >= 2 {
		if g, ok := languageGlobs[parts[1]]; ok {
			return g
		}
	}
	return []string{"**/*"}
}
