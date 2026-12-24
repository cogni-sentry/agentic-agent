package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const maxApplicationPlistBytes = 2 << 20

// readApplicationPlist decodes XML property lists in-process. macOS binary
// plists use the system plutil converter with bounded time and output.
func readApplicationPlist(ctx context.Context, path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) > maxApplicationPlistBytes {
		return nil, errors.New("property list exceeds inventory size bound")
	}
	if bytes.HasPrefix(data, []byte("bplist")) {
		return readBinaryApplicationPlist(ctx, path)
	}
	return parseXMLApplicationPlist(data)
}

func readBinaryApplicationPlist(parent context.Context, path string) (map[string]any, error) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", path)
	stdout := newLimitedBuffer(256 << 10)
	command.Stdout = stdout
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(stdout.String()), &result); err != nil {
		return nil, err
	}
	return result, nil
}

func parseXMLApplicationPlist(data []byte) (map[string]any, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "plist":
			continue
		case "dict":
			value, err := parsePlistElement(decoder, start)
			if err != nil {
				return nil, err
			}
			result, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New("property list root is not a dictionary")
			}
			return result, nil
		default:
			return nil, fmt.Errorf("unexpected property list root %q", start.Name.Local)
		}
	}
}

func parsePlistElement(decoder *xml.Decoder, start xml.StartElement) (any, error) {
	switch strings.ToLower(start.Name.Local) {
	case "dict":
		result := make(map[string]any)
		for {
			token, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			switch typed := token.(type) {
			case xml.EndElement:
				if typed.Name.Local == start.Name.Local {
					return result, nil
				}
			case xml.StartElement:
				if typed.Name.Local != "key" {
					return nil, fmt.Errorf("expected plist key, got %q", typed.Name.Local)
				}
				var key string
				if err := decoder.DecodeElement(&key, &typed); err != nil {
					return nil, err
				}
				var valueStart xml.StartElement
				for {
					valueToken, err := decoder.Token()
					if err != nil {
						return nil, err
					}
					if candidate, ok := valueToken.(xml.StartElement); ok {
						valueStart = candidate
						break
					}
					if _, ok := valueToken.(xml.EndElement); ok {
						return nil, errors.New("property list key has no value")
					}
				}
				value, err := parsePlistElement(decoder, valueStart)
				if err != nil {
					return nil, err
				}
				result[key] = value
			}
		}
	case "array":
		var result []any
		for {
			token, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			switch typed := token.(type) {
			case xml.EndElement:
				if typed.Name.Local == start.Name.Local {
					return result, nil
				}
			case xml.StartElement:
				value, err := parsePlistElement(decoder, typed)
				if err != nil {
					return nil, err
				}
				result = append(result, value)
			}
		}
	case "true":
		if err := decoder.Skip(); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := decoder.Skip(); err != nil {
			return nil, err
		}
		return false, nil
	default:
		var value string
		if err := decoder.DecodeElement(&value, &start); err != nil {
			return nil, err
		}
		return value, nil
	}
}

func plistText(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := values[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
