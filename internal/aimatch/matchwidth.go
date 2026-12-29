package aimatch

import (
	"regexp/syntax"
	"unicode/utf8"
)

// maxMatchWidthBytes returns a conservative upper bound for bytes consumed by
// one match. A negative result means the expression can span an unbounded
// number of bytes and must be evaluated against the complete content unit.
func maxMatchWidthBytes(pattern string) int {
	expression, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return -1
	}
	return regexpMaxWidth(expression)
}

func regexpMaxWidth(expression *syntax.Regexp) int {
	if expression == nil {
		return 0
	}
	switch expression.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch,
		syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0
	case syntax.OpLiteral:
		return utf8.RuneCountInString(string(expression.Rune)) * utf8.UTFMax
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return utf8.UTFMax
	case syntax.OpCapture:
		if len(expression.Sub) != 1 {
			return 0
		}
		return regexpMaxWidth(expression.Sub[0])
	case syntax.OpStar, syntax.OpPlus:
		if len(expression.Sub) != 1 || regexpMaxWidth(expression.Sub[0]) == 0 {
			return 0
		}
		return -1
	case syntax.OpQuest:
		if len(expression.Sub) != 1 {
			return 0
		}
		return regexpMaxWidth(expression.Sub[0])
	case syntax.OpRepeat:
		if len(expression.Sub) != 1 {
			return 0
		}
		width := regexpMaxWidth(expression.Sub[0])
		if width == 0 {
			return 0
		}
		if width < 0 || expression.Max < 0 {
			return -1
		}
		if expression.Max > int(^uint(0)>>1)/width {
			return -1
		}
		return expression.Max * width
	case syntax.OpConcat:
		total := 0
		for _, child := range expression.Sub {
			width := regexpMaxWidth(child)
			if width < 0 {
				return -1
			}
			if total > int(^uint(0)>>1)-width {
				return -1
			}
			total += width
		}
		return total
	case syntax.OpAlternate:
		maximum := 0
		for _, child := range expression.Sub {
			width := regexpMaxWidth(child)
			if width < 0 {
				return -1
			}
			maximum = max(maximum, width)
		}
		return maximum
	default:
		return -1
	}
}
