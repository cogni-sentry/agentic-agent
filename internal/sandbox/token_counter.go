package sandbox

import (
	"strings"

	"github.com/tiktoken-go/tokenizer"
)

type BPETokenCounter struct {
	codec tokenizer.Codec
	name  string
}

func NewBPETokenCounter(model string) TokenCounter {
	normalized := strings.ToLower(strings.TrimSpace(model))
	encoding := tokenizer.Cl100kBase
	switch {
	case strings.Contains(normalized, "gpt-4o"),
		strings.Contains(normalized, "gpt-4.1"),
		strings.Contains(normalized, "gpt-5"),
		strings.HasPrefix(normalized, "o1"),
		strings.HasPrefix(normalized, "o3"),
		strings.HasPrefix(normalized, "o4"):
		encoding = tokenizer.O200kBase
	}
	codec, err := tokenizer.Get(encoding)
	if err != nil {
		return ConservativeTokenCounter{}
	}
	return BPETokenCounter{codec: codec, name: string(encoding)}
}

func (c BPETokenCounter) CountTokens(value string) int {
	if c.codec == nil {
		return ConservativeTokenCounter{}.CountTokens(value)
	}
	count, err := c.codec.Count(value)
	if err != nil {
		return ConservativeTokenCounter{}.CountTokens(value)
	}
	return count
}

func (c BPETokenCounter) TokenizerName() string {
	if c.name == "" {
		return ConservativeTokenCounter{}.TokenizerName()
	}
	return c.name
}
