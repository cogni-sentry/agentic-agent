package aimatch

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// matchSegment maps one contiguous range in the normalized matching view back
// to the decoded content unit. Ordinary UTF-8 bytes are identity-mapped.
// Removed format controls create gaps; folded line endings map to one space.
type matchSegment struct {
	viewStart   int
	viewEnd     int
	sourceStart int
	sourceEnd   int
	identity    bool
}

type matchView struct {
	text     string
	source   string
	segments []matchSegment
}

func newMatchView(source string, decodeJSONEscapes bool) matchView {
	if !matchViewNeedsNormalization(source, decodeJSONEscapes) {
		segments := make([]matchSegment, 0, 1)
		if len(source) > 0 {
			segments = append(segments, matchSegment{
				viewStart: 0, viewEnd: len(source),
				sourceStart: 0, sourceEnd: len(source), identity: true,
			})
		}
		return matchView{text: source, source: source, segments: segments}
	}

	var builder strings.Builder
	builder.Grow(len(source))
	segments := make([]matchSegment, 0, 8)
	appendIdentity := func(raw string, sourceStart int) {
		if raw == "" {
			return
		}
		viewStart := builder.Len()
		builder.WriteString(raw)
		viewEnd := builder.Len()
		sourceEnd := sourceStart + len(raw)
		if count := len(segments); count > 0 {
			last := &segments[count-1]
			if last.identity && last.viewEnd == viewStart &&
				last.sourceEnd == sourceStart {
				last.viewEnd = viewEnd
				last.sourceEnd = sourceEnd
				return
			}
		}
		segments = append(segments, matchSegment{
			viewStart: viewStart, viewEnd: viewEnd,
			sourceStart: sourceStart, sourceEnd: sourceEnd, identity: true,
		})
	}
	appendReplacement := func(replacement string, sourceStart, sourceEnd int) {
		viewStart := builder.Len()
		builder.WriteString(replacement)
		segments = append(segments, matchSegment{
			viewStart: viewStart, viewEnd: builder.Len(),
			sourceStart: sourceStart, sourceEnd: sourceEnd, identity: false,
		})
	}
	appendDecodedRune := func(value rune, sourceStart, sourceEnd int) {
		if unicode.Is(unicode.Cf, value) {
			return
		}
		if isMatchViewLineEnding(value) {
			appendReplacement(" ", sourceStart, sourceEnd)
			return
		}
		appendReplacement(string(value), sourceStart, sourceEnd)
	}

	inJSONString := false
	for sourceOffset := 0; sourceOffset < len(source); {
		if decodeJSONEscapes {
			current := source[sourceOffset]
			if current == '"' {
				inJSONString = !inJSONString
				appendIdentity(source[sourceOffset:sourceOffset+1], sourceOffset)
				sourceOffset++
				continue
			}
			if inJSONString && current == '\\' && sourceOffset+1 < len(source) {
				escaped := source[sourceOffset+1]
				sourceEnd := sourceOffset + 2
				switch escaped {
				case 'n':
					appendDecodedRune('\n', sourceOffset, sourceEnd)
					sourceOffset = sourceEnd
					continue
				case 'r':
					appendDecodedRune('\r', sourceOffset, sourceEnd)
					sourceOffset = sourceEnd
					continue
				case 't':
					appendDecodedRune('\t', sourceOffset, sourceEnd)
					sourceOffset = sourceEnd
					continue
				case 'b':
					appendDecodedRune('\b', sourceOffset, sourceEnd)
					sourceOffset = sourceEnd
					continue
				case 'f':
					appendDecodedRune('\f', sourceOffset, sourceEnd)
					sourceOffset = sourceEnd
					continue
				case '"', '\\', '/':
					appendDecodedRune(rune(escaped), sourceOffset, sourceEnd)
					sourceOffset = sourceEnd
					continue
				case 'u':
					if value, consumed, ok := decodeJSONUnicodeEscape(source[sourceOffset:]); ok {
						appendDecodedRune(value, sourceOffset, sourceOffset+consumed)
						sourceOffset += consumed
						continue
					}
				}
			}
		}
		value, size := utf8.DecodeRuneInString(source[sourceOffset:])
		if value == utf8.RuneError && size == 1 {
			// Invalid UTF-8 cannot be a Unicode format control. Preserve it
			// byte-for-byte so the view never changes coverage semantics.
			appendIdentity(source[sourceOffset:sourceOffset+1], sourceOffset)
			sourceOffset++
			continue
		}
		nextOffset := sourceOffset + size
		if value == '\r' && nextOffset < len(source) && source[nextOffset] == '\n' {
			appendReplacement(" ", sourceOffset, nextOffset+1)
			sourceOffset = nextOffset + 1
			continue
		}
		if unicode.Is(unicode.Cf, value) {
			sourceOffset = nextOffset
			continue
		}
		if isMatchViewLineEnding(value) {
			appendReplacement(" ", sourceOffset, nextOffset)
		} else {
			appendIdentity(source[sourceOffset:nextOffset], sourceOffset)
		}
		sourceOffset = nextOffset
	}

	return matchView{text: builder.String(), source: source, segments: segments}
}

func matchViewNeedsNormalization(value string, decodeJSONEscapes bool) bool {
	if decodeJSONEscapes && strings.Contains(value, `\`) {
		return true
	}
	for _, candidate := range value {
		if unicode.Is(unicode.Cf, candidate) || isMatchViewLineEnding(candidate) {
			return true
		}
	}
	return false
}

func decodeJSONUnicodeEscape(value string) (rune, int, bool) {
	if len(value) < 6 || value[0] != '\\' || value[1] != 'u' {
		return 0, 0, false
	}
	first, err := strconv.ParseUint(value[2:6], 16, 16)
	if err != nil {
		return 0, 0, false
	}
	firstRune := rune(first)
	if firstRune >= 0xdc00 && firstRune <= 0xdfff {
		return 0, 0, false
	}
	if !utf16.IsSurrogate(firstRune) {
		return firstRune, 6, true
	}
	if len(value) < 12 || value[6] != '\\' || value[7] != 'u' {
		return 0, 0, false
	}
	second, err := strconv.ParseUint(value[8:12], 16, 16)
	if err != nil || second < 0xdc00 || second > 0xdfff {
		return 0, 0, false
	}
	return utf16.DecodeRune(firstRune, rune(second)), 12, true
}

func isMatchViewLineEnding(value rune) bool {
	switch value {
	case '\r', '\n', '\v', '\f', '\u0085', '\u2028', '\u2029':
		return true
	default:
		return false
	}
}

// sourceRange maps half-open byte offsets in the normalized view back to the
// decoded content unit. Removed format controls between matched bytes stay
// inside the evidence range, while bytes outside the match remain excluded.
func (view matchView) sourceRange(start, end int) (int, int) {
	if start < 0 {
		start = 0
	}
	if end > len(view.text) {
		end = len(view.text)
	}
	if start >= end || len(view.segments) == 0 {
		return 0, 0
	}
	sourceStart := -1
	sourceEnd := -1
	for _, segment := range view.segments {
		if sourceStart < 0 && start < segment.viewEnd && end > segment.viewStart {
			if segment.identity {
				sourceStart = segment.sourceStart + max(0, start-segment.viewStart)
			} else {
				sourceStart = segment.sourceStart
			}
		}
		if end > segment.viewStart && start < segment.viewEnd {
			if segment.identity {
				offset := end - segment.viewStart
				if offset < 0 {
					offset = 0
				}
				if offset > segment.viewEnd-segment.viewStart {
					offset = segment.viewEnd - segment.viewStart
				}
				sourceEnd = segment.sourceStart + offset
			} else {
				sourceEnd = segment.sourceEnd
			}
		}
	}
	if sourceStart < 0 || sourceEnd < sourceStart {
		return 0, 0
	}
	return sourceStart, sourceEnd
}
