package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// directoryListFlag accepts an existing absolute directory for each repeatable
// option.
type directoryListFlag []string

func (values *directoryListFlag) String() string {
	if values == nil {
		return ""
	}
	return strings.Join(*values, ",")
}

func (values *directoryListFlag) Set(raw string) error {
	if values == nil {
		return fmt.Errorf("directory list flag is unavailable")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("value must not be empty")
	}
	absolute, err := filepath.Abs(raw)
	if err != nil {
		return err
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("value is not a directory: %s", absolute)
	}
	for _, existing := range *values {
		if existing == absolute {
			return nil
		}
	}
	*values = append(*values, absolute)
	return nil
}

func (values directoryListFlag) values() []string {
	return append([]string(nil), values...)
}
