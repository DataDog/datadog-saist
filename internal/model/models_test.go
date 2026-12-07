package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLunaDirectProviderModel(t *testing.T) {
	m, err := GetModelOrPassthrough("openai-gpt-5.6-luna", false)
	assert.NoError(t, err)
	assert.True(t, m.IsOpenAI())
	assert.False(t, m.IsCustom())
	assert.Equal(t, "gpt-5.6-luna", m.ToAPIModel())
	assert.Contains(t, GetAllModelStrings(), "openai-gpt-5.6-luna")
	byID, ok := GetModelByID(m.ID)
	assert.True(t, ok)
	assert.Equal(t, m, byID)
}

func TestLunaGatewayModel(t *testing.T) {
	m, err := GetModelOrPassthrough("openai-gpt-5.6-luna", true)
	assert.NoError(t, err)
	assert.Equal(t, "openai/gpt-5.6-luna", m.ToAPIModelWithFormat(true))
}

func TestClaude55SonnetDirectProviderModel(t *testing.T) {
	m, err := GetModelOrPassthrough("claude-5.5-sonnet", false)
	assert.NoError(t, err)
	assert.True(t, m.IsAnthropic())
	assert.False(t, m.IsCustom())
	assert.Equal(t, "claude-sonnet-5-5", m.ToAPIModel())
	assert.Contains(t, GetAllModelStrings(), "claude-5.5-sonnet")
	byID, ok := GetModelByID(m.ID)
	assert.True(t, ok)
	assert.Equal(t, m, byID)
}

func TestClaude55SonnetGatewayModel(t *testing.T) {
	m, err := GetModelOrPassthrough("claude-5.5-sonnet", true)
	assert.NoError(t, err)
	assert.Equal(t, "anthropic/claude-sonnet-5-5", m.ToAPIModelWithFormat(true))
}

func TestRetiredClaude45SonnetUnsupportedInDirectMode(t *testing.T) {
	_, err := GetModelOrPassthrough("claude-4.5-sonnet", false)
	assert.Error(t, err)
	assert.NotContains(t, GetAllModelStrings(), "claude-4.5-sonnet")
}
