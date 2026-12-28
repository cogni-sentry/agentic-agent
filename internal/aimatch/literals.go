package aimatch

import (
	"bufio"
	"io"
	"os"
	"unicode"
	"unicode/utf8"
)

type literalAutomaton struct {
	nodes      []literalNode
	fail       []int
	output     [][]int
	literals   []string
	literalIDs map[string]int
}

type literalNode struct {
	next map[rune]int
}

func buildLiteralAutomaton(filters []rulePrefilter) *literalAutomaton {
	automaton := &literalAutomaton{
		nodes:      []literalNode{{next: make(map[rune]int)}},
		fail:       []int{0},
		output:     [][]int{nil},
		literalIDs: make(map[string]int),
	}
	for _, filter := range filters {
		for _, literal := range filter.literals {
			id, exists := automaton.literalIDs[literal]
			if !exists {
				id = len(automaton.literals)
				automaton.literalIDs[literal] = id
				automaton.literals = append(automaton.literals, literal)
			}
			state := 0
			for _, character := range literal {
				next, found := automaton.nodes[state].next[character]
				if !found {
					next = len(automaton.nodes)
					automaton.nodes[state].next[character] = next
					automaton.nodes = append(automaton.nodes, literalNode{next: make(map[rune]int)})
					automaton.fail = append(automaton.fail, 0)
					automaton.output = append(automaton.output, nil)
				}
				state = next
			}
			automaton.output[state] = append(automaton.output[state], id)
		}
	}
	queue := make([]int, 0, len(automaton.nodes))
	for _, child := range automaton.nodes[0].next {
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		for character, child := range automaton.nodes[state].next {
			fallback := automaton.fail[state]
			for fallback != 0 {
				if _, found := automaton.nodes[fallback].next[character]; found {
					break
				}
				fallback = automaton.fail[fallback]
			}
			if target, found := automaton.nodes[fallback].next[character]; found &&
				target != child {
				automaton.fail[child] = target
			}
			automaton.output[child] = append(
				automaton.output[child], automaton.output[automaton.fail[child]]...,
			)
			queue = append(queue, child)
		}
	}
	return automaton
}

func (automaton *literalAutomaton) matchReader(reader io.Reader) map[string]bool {
	found := make(map[string]bool)
	if automaton == nil || len(automaton.literals) == 0 {
		return found
	}
	buffered := bufio.NewReaderSize(reader, 64*1024)
	state := 0
	for {
		character, _, err := buffered.ReadRune()
		if err != nil {
			break
		}
		if character >= utf8.RuneSelf {
			character = unicode.ToLower(character)
		} else if character >= 'A' && character <= 'Z' {
			character += 'a' - 'A'
		}
		for {
			if next, ok := automaton.nodes[state].next[character]; ok {
				state = next
				break
			}
			if state == 0 {
				break
			}
			state = automaton.fail[state]
		}
		for _, id := range automaton.output[state] {
			found[automaton.literals[id]] = true
		}
	}
	return found
}

func (automaton *literalAutomaton) matchFile(path string) (map[string]bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return automaton.matchReader(file), nil
}
