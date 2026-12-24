package aimatch

import (
	"regexp/syntax"
	"strings"
)

const maxRulePrefilterTerms = 8192

// rulePrefilter is a conservative prefilter derived from a regular expression.
// A text can match the regex only when one term matches: every alternative
// literal group in that term must occur. The original regex always performs the
// final, authoritative check.
type rulePrefilter struct {
	terms    []rulePrefilterTerm
	literals []string
}

type rulePrefilterTerm []rulePrefilterGroup

type rulePrefilterGroup []string

func (filter rulePrefilter) matches(value string) bool {
	return filter.matchesCached(buildRulePrefilterCache(strings.ToLower(value), filter))
}

func (filter rulePrefilter) matchesCached(cache map[string]bool) bool {
	if len(filter.terms) == 0 {
		return true
	}
	for _, term := range filter.terms {
		matched := true
		for _, group := range term {
			if !containsAnyCachedLiteral(cache, group) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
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

func containsAnyCachedLiteral(cache map[string]bool, literals []string) bool {
	if len(literals) == 0 {
		return true
	}
	for _, literal := range literals {
		if cache[literal] {
			return true
		}
	}
	return false
}

func buildRulePrefilter(pattern string) rulePrefilter {
	expression, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return rulePrefilter{}
	}
	filter, complete := requiredSyntaxPrefilter(expression)
	if !complete {
		return rulePrefilter{}
	}
	seen := map[string]bool{}
	for _, term := range filter.terms {
		for _, group := range term {
			for _, literal := range group {
				if !seen[literal] {
					seen[literal] = true
					filter.literals = append(filter.literals, literal)
				}
			}
		}
	}
	return filter
}

func requiredSyntaxPrefilter(expression *syntax.Regexp) (rulePrefilter, bool) {
	if expression == nil {
		return rulePrefilter{}, false
	}
	switch expression.Op {
	case syntax.OpLiteral:
		value := strings.ToLower(string(expression.Rune))
		if value == "" {
			return rulePrefilter{}, false
		}
		return rulePrefilter{terms: []rulePrefilterTerm{{
			rulePrefilterGroup{value},
		}}}, true
	case syntax.OpCapture, syntax.OpPlus:
		if len(expression.Sub) == 1 {
			return requiredSyntaxPrefilter(expression.Sub[0])
		}
	case syntax.OpRepeat:
		if expression.Min > 0 && len(expression.Sub) == 1 {
			return requiredSyntaxPrefilter(expression.Sub[0])
		}
	case syntax.OpConcat:
		current := []rulePrefilterTerm{{}}
		found := false
		for _, child := range expression.Sub {
			childFilter, complete := requiredSyntaxPrefilter(child)
			if !complete {
				continue
			}
			next := make([]rulePrefilterTerm, 0, len(current)*len(childFilter.terms))
			for _, prefix := range current {
				for _, suffix := range childFilter.terms {
					term := make(rulePrefilterTerm, 0, len(prefix)+len(suffix))
					term = append(term, prefix...)
					term = append(term, suffix...)
					next = append(next, term)
					if len(next) > maxRulePrefilterTerms {
						return rulePrefilter{}, false
					}
				}
			}
			current = next
			found = true
		}
		if found {
			return rulePrefilter{terms: current}, true
		}
	case syntax.OpAlternate:
		var terms []rulePrefilterTerm
		for _, child := range expression.Sub {
			childFilter, complete := requiredSyntaxPrefilter(child)
			if !complete || len(terms)+len(childFilter.terms) > maxRulePrefilterTerms {
				return rulePrefilter{}, false
			}
			terms = append(terms, childFilter.terms...)
		}
		if len(terms) > 0 {
			return rulePrefilter{terms: terms}, true
		}
	}
	return rulePrefilter{}, false
}
