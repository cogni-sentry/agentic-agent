package aimatch

import (
	"regexp/syntax"
	"strings"
)

// rulePrefilter is a conservative prefilter derived from a regular expression.
// Its compact boolean tree records only conditions that every regexp match
// must satisfy. The original regexp always performs the authoritative check.
type rulePrefilter struct {
	root     *rulePrefilterFormula
	literals []string
}

type rulePrefilterFormula struct {
	all      bool
	literal  string
	children []*rulePrefilterFormula
}

func (formula *rulePrefilterFormula) matches(cache map[string]bool) bool {
	if formula == nil {
		return true
	}
	if formula.literal != "" {
		return cache[formula.literal]
	}
	if formula.all {
		for _, child := range formula.children {
			if !child.matches(cache) {
				return false
			}
		}
		return true
	}
	for _, child := range formula.children {
		if child.matches(cache) {
			return true
		}
	}
	return false
}

func (filter rulePrefilter) matches(value string) bool {
	return filter.matchesCached(buildRulePrefilterCache(strings.ToLower(value), filter))
}

func (filter rulePrefilter) matchesCached(cache map[string]bool) bool {
	return filter.root.matches(cache)
}

func buildRulePrefilterCache(value string, filters ...rulePrefilter) map[string]bool {
	size := 0
	for _, filter := range filters {
		size += len(filter.literals)
	}
	cache := make(map[string]bool, size)
	for _, filter := range filters {
		for _, literal := range filter.literals {
			if _, exists := cache[literal]; exists {
				continue
			}
			cache[literal] = strings.Contains(value, literal)
		}
	}
	return cache
}

func buildRulePrefilter(pattern string) rulePrefilter {
	expression, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return rulePrefilter{}
	}
	root := syntaxPrefilterFormula(expression)
	if root == nil {
		return rulePrefilter{}
	}
	seen := map[string]bool{}
	filter := rulePrefilter{root: root}
	var collect func(*rulePrefilterFormula)
	collect = func(formula *rulePrefilterFormula) {
		if formula == nil {
			return
		}
		if formula.literal != "" {
			if !seen[formula.literal] {
				seen[formula.literal] = true
				filter.literals = append(filter.literals, formula.literal)
			}
			return
		}
		for _, child := range formula.children {
			collect(child)
		}
	}
	collect(root)
	return filter
}

func syntaxPrefilterFormula(expression *syntax.Regexp) *rulePrefilterFormula {
	if expression == nil {
		return nil
	}
	switch expression.Op {
	case syntax.OpLiteral:
		value := strings.ToLower(string(expression.Rune))
		if value == "" {
			return nil
		}
		return &rulePrefilterFormula{literal: value}
	case syntax.OpCapture, syntax.OpPlus:
		if len(expression.Sub) == 1 {
			return syntaxPrefilterFormula(expression.Sub[0])
		}
	case syntax.OpRepeat:
		if expression.Min > 0 && len(expression.Sub) == 1 {
			return syntaxPrefilterFormula(expression.Sub[0])
		}
	case syntax.OpConcat:
		children := make([]*rulePrefilterFormula, 0, len(expression.Sub))
		for _, child := range expression.Sub {
			if formula := syntaxPrefilterFormula(child); formula != nil {
				children = append(children, formula)
			}
		}
		if len(children) == 1 {
			return children[0]
		}
		if len(children) > 1 {
			return &rulePrefilterFormula{all: true, children: children}
		}
	case syntax.OpAlternate:
		children := make([]*rulePrefilterFormula, 0, len(expression.Sub))
		for _, child := range expression.Sub {
			formula := syntaxPrefilterFormula(child)
			if formula == nil {
				// One unrestricted branch can match without any literal.
				return nil
			}
			children = append(children, formula)
		}
		if len(children) == 1 {
			return children[0]
		}
		if len(children) > 1 {
			return &rulePrefilterFormula{children: children}
		}
	}
	return nil
}
