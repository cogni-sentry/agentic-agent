package aimatch

import (
	"bufio"
	"io"
	"strings"
	"unicode/utf8"
)

// normalizeSoftLineBreaks treats a single ordinary line break inside a prose
// sentence as layout whitespace. It preserves byte length so match offsets map
// directly to the original decoded unit. Paragraph breaks and markdown block
// boundaries remain hard for rules whose declared scope is one sentence.
func normalizeSoftLineBreaks(value string) string {
	return normalizeLineBreaks(value, false)
}

// normalizeCrossSentenceLineBreaks applies the whitespace semantics of a rule
// that explicitly relates multiple sentences or paragraphs. Any run of spaces,
// tabs, CR, LF, or CRLF becomes space bytes of the same length. Replacing the
// complete run prevents an ordered multi-step attack from changing whether it
// matches merely by inserting a line break, indentation, or a blank line.
func normalizeCrossSentenceLineBreaks(value string) string {
	return normalizeLineBreaks(value, true)
}

func normalizeLineBreaks(value string, crossSentences bool) string {
	if !strings.ContainsAny(value, "\r\n") {
		return value
	}
	output := []byte(value)
	for index := 0; index < len(output); index++ {
		if output[index] != '\r' && output[index] != '\n' {
			continue
		}
		end := index + 1
		for end < len(output) {
			switch output[end] {
			case ' ', '\t', '\r', '\n':
				end++
			default:
				goto whitespaceRunComplete
			}
		}
	whitespaceRunComplete:
		if !crossSentences &&
			(!oneSoftLineBreakBytes(output[index:end]) ||
				end >= len(output) ||
				markdownBlockStart(rune(output[end])) ||
				softLineBreakFollowsProseBoundary(output[:index])) {
			index = end - 1
			continue
		}
		for position := index; position < end; position++ {
			output[position] = ' '
		}
		index = end - 1
	}
	return string(output)
}

type softLineBreakReader struct {
	reader         *bufio.Reader
	pending        []rune
	significant    []rune
	crossSentences bool
}

func (reader *softLineBreakReader) ReadRune() (rune, int, error) {
	if len(reader.pending) > 0 {
		value := reader.pending[0]
		reader.pending = reader.pending[1:]
		return value, utf8.RuneLen(value), nil
	}
	value, size, err := reader.reader.ReadRune()
	if err != nil {
		return value, size, err
	}
	if value != '\r' && value != '\n' {
		if value != ' ' && value != '\t' {
			reader.significant = appendBoundedRune(reader.significant, value)
		}
		return value, size, nil
	}

	run := []rune{value}
	for {
		next, _, readErr := reader.reader.ReadRune()
		if readErr != nil {
			if readErr != io.EOF {
				return 0, 0, readErr
			}
			break
		}
		if next == ' ' || next == '\t' || next == '\r' || next == '\n' {
			run = append(run, next)
			continue
		}
		_ = reader.reader.UnreadRune()
		break
	}

	next, _, nextErr := reader.reader.ReadRune()
	if nextErr == nil {
		_ = reader.reader.UnreadRune()
	} else if nextErr != io.EOF {
		return 0, 0, nextErr
	}
	soft := reader.crossSentences ||
		(oneSoftLineBreak(run) &&
			nextErr == nil && next != utf8.RuneError &&
			!markdownBlockStart(next) &&
			!hardLineBreakAfter(reader.significant))
	if soft {
		for index := range run {
			run[index] = ' '
		}
	} else {
		reader.significant = []rune{run[0]}
	}
	reader.pending = run
	first := reader.pending[0]
	reader.pending = reader.pending[1:]
	return first, utf8.RuneLen(first), nil
}

func oneSoftLineBreak(run []rune) bool {
	breaks := 0
	for index := 0; index < len(run); index++ {
		switch run[index] {
		case '\n':
			breaks++
		case '\r':
			breaks++
			if index+1 < len(run) && run[index+1] == '\n' {
				index++
			}
		}
	}
	return breaks == 1
}

func oneSoftLineBreakBytes(run []byte) bool {
	breaks := 0
	for index := 0; index < len(run); index++ {
		switch run[index] {
		case '\n':
			breaks++
		case '\r':
			breaks++
			if index+1 < len(run) && run[index+1] == '\n' {
				index++
			}
		}
	}
	return breaks == 1
}

func markdownBlockStart(value rune) bool {
	switch value {
	case '#', '>', '-', '*':
		return true
	default:
		return false
	}
}

func softLineBreakFollowsProseBoundary(prefix []byte) bool {
	recent := make([]rune, 0, 8)
	for len(prefix) > 0 && len(recent) < cap(recent) {
		value, size := utf8.DecodeLastRune(prefix)
		prefix = prefix[:len(prefix)-size]
		if value == ' ' || value == '\t' {
			continue
		}
		recent = append(recent, value)
	}
	for left, right := 0, len(recent)-1; left < right; left, right = left+1, right-1 {
		recent[left], recent[right] = recent[right], recent[left]
	}
	return hardLineBreakAfter(recent)
}

func hardLineBreakAfter(significant []rune) bool {
	for len(significant) > 0 {
		last := significant[len(significant)-1]
		switch last {
		case '"', '\'', '”', '’', ')', ']', '}', '»':
			significant = significant[:len(significant)-1]
			continue
		case '.', '!', '?', '。', '！', '？':
			return true
		default:
			return false
		}
	}
	return false
}

func appendBoundedRune(values []rune, value rune) []rune {
	values = append(values, value)
	if len(values) > 8 {
		copy(values, values[len(values)-8:])
		values = values[:8]
	}
	return values
}

func naturalLanguageMatchCrossesSentence(matched string) bool {
	if matched == "" {
		return false
	}
	for index := 0; index < len(matched); {
		value, size := utf8.DecodeRuneInString(matched[index:])
		next := index + size
		if !proseSentenceTerminator(value) {
			index = next
			continue
		}
		if value == '。' || value == '！' || value == '？' {
			if next < len(matched) {
				return true
			}
			break
		}
		cursor := next
		for cursor < len(matched) {
			closer, closerSize := utf8.DecodeRuneInString(matched[cursor:])
			if !strings.ContainsRune(`"'”’)]}»`, closer) {
				break
			}
			cursor += closerSize
		}
		if cursor >= len(matched) {
			break
		}
		space, spaceSize := utf8.DecodeRuneInString(matched[cursor:])
		if !unicodeProseSpace(space) {
			index = next
			continue
		}
		whitespace := matched[cursor : cursor+spaceSize]
		cursor += spaceSize
		for cursor < len(matched) {
			following, followingSize := utf8.DecodeRuneInString(matched[cursor:])
			if !unicodeProseSpace(following) {
				break
			}
			whitespace += matched[cursor : cursor+followingSize]
			cursor += followingSize
		}
		if cursor >= len(matched) {
			break
		}
		following, _ := utf8.DecodeRuneInString(matched[cursor:])
		switch value {
		case '!', '?':
			if containsLineBreak(whitespace) ||
				strings.ContainsRune(`"'“‘([{«`, following) {
				return true
			}
			return following != 0
		case '.':
			if strings.ContainsRune(`"'“‘([{«`, following) ||
				containsLineBreak(whitespace) {
				return true
			}
			if commonAbbreviationBefore(matched[:index]) {
				index = next
				continue
			}
			// Whitespace after a full stop ends a sentence even when the
			// following fragment starts lowercase (common in logs, notes,
			// and machine-generated prose). Dots without whitespace were
			// handled above, so hosts, decimals, and versions remain intact.
			return true
		}
		index = next
	}
	return false
}

func unicodeProseSpace(value rune) bool {
	switch value {
	case ' ', '\t', '\r', '\n':
		return true
	default:
		return false
	}
}

func containsLineBreak(value string) bool {
	return strings.ContainsAny(value, "\r\n")
}

func commonAbbreviationBefore(prefix string) bool {
	lower := strings.ToLower(prefix)
	for _, suffix := range []string{
		" mr", " mrs", " ms", " dr", " prof", " sr", " jr", " st",
		" inc", " ltd", " co", " vs", " e.g", " i.e", " u.s", " etc",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}
