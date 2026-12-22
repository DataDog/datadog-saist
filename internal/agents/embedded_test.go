package agents

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLoadLocalRules(t *testing.T) {
	rules, err := LoadLocalRules()
	assert.Nil(t, err)
	assert.NotEmpty(t, rules)

	ids := make(map[string]bool)
	for i := range rules {
		ids[rules[i].ID] = true
	}
	assert.True(t, ids["datadog/go-sqli"], "expected datadog-go-sqli.md to produce ID datadog/go-sqli")
}

func TestGlobsForCppRule(t *testing.T) {
	globs := globsForFilename("datadog-cpp-cmdi")
	assert.Contains(t, globs, "**/*.cpp")
	assert.Contains(t, globs, "**/*.hpp")
	assert.NotContains(t, globs, "**/*.c")
	assert.NotContains(t, globs, "**/*.cp")
}

func TestLoadLocalRuleUsesExactPromptBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "datadog-go-sqli.md")
	content := []byte("# Local rule\n\nExact bytes.\n")
	if !assert.NoError(t, os.WriteFile(path, content, 0600)) {
		return
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(content))
	rule, err := LoadLocalRule(path, digest)
	assert.NoError(t, err)
	assert.Equal(t, "datadog/go-sqli", rule.ID)
	assert.Equal(t, string(content), rule.Content)
	assert.Equal(t, []string{"**/*.go"}, rule.Globs)

	if !assert.NoError(t, os.WriteFile(path, append(content, '\n'), 0600)) {
		return
	}
	_, err = LoadLocalRule(path, digest)
	assert.ErrorContains(t, err, "SHA-256 does not match")
}

func TestLoadLocalRuleRejectsNonRuleFilename(t *testing.T) {
	_, err := LoadLocalRule(filepath.Join(t.TempDir(), "candidate.md"), "")
	assert.ErrorContains(t, err, "filename must be datadog-")
}
