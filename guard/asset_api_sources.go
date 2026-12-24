package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// stringListFlag accepts an absolute, existing regular file for each repeatable
// option. It stores only paths; credentials remain in the source's environment
// or private token file and never enter guard arguments.
type stringListFlag []string

func (values *stringListFlag) String() string {
	if values == nil {
		return ""
	}
	return strings.Join(*values, ",")
}

func (values *stringListFlag) Set(raw string) error {
	if values == nil {
		return fmt.Errorf("string list flag is unavailable")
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
	if !info.Mode().IsRegular() {
		return fmt.Errorf("value is not a regular file: %s", absolute)
	}
	for _, existing := range *values {
		if existing == absolute {
			return nil
		}
	}
	*values = append(*values, absolute)
	return nil
}

func (values stringListFlag) values() []string {
	return append([]string(nil), values...)
}

func (values stringListFlag) pairs(flag string) []string {
	pairs := make([]string, 0, len(values)*2)
	for _, value := range values {
		pairs = append(pairs, flag, value)
	}
	return pairs
}
