package aimatch

import (
	"sort"
	"strings"
	"sync"
)

const (
	largeUnitProcessingThreshold = 8 << 20
	largeUnitChunkBytes          = 1 << 20
	largeUnitChunkOverlapBytes   = 64 << 10
	largeUnitContextPadding      = 4 << 10
	largeUnitParallelWorkers     = 8
)

type largeUnitWindow struct {
	start int
	end   int
}

type largeUnitMatchTask struct {
	ruleIndex   int
	windowIndex int
}

var largeUnitWorkSlots = make(chan struct{}, largeUnitParallelWorkers)

func runLargeUnitParallel(count int, work func(int)) {
	if count <= 0 {
		return
	}
	workers := min(count, largeUnitParallelWorkers)
	jobs := make(chan int, workers)
	var wait sync.WaitGroup
	wait.Add(workers)
	for range workers {
		go func() {
			defer wait.Done()
			for index := range jobs {
				largeUnitWorkSlots <- struct{}{}
				work(index)
				<-largeUnitWorkSlots
			}
		}()
	}
	for index := range count {
		jobs <- index
	}
	close(jobs)
	wait.Wait()
}

func largeUnitWindows(length, overlap int) []largeUnitWindow {
	if length <= 0 {
		return nil
	}
	if overlap < 0 {
		overlap = 0
	}
	if overlap >= largeUnitChunkBytes {
		overlap = largeUnitChunkBytes - 1
	}
	step := largeUnitChunkBytes - overlap
	windows := make([]largeUnitWindow, 0, length/step+1)
	for start := 0; start < length; start += step {
		end := min(start+largeUnitChunkBytes, length)
		windows = append(windows, largeUnitWindow{start: start, end: end})
		if end == length {
			break
		}
	}
	return windows
}

func buildLargeRulePrefilterCache(
	value string,
	filters []rulePrefilter,
) map[string]bool {
	literals := make([]string, 0)
	seen := make(map[string]struct{})
	maximumLiteralBytes := 0
	size := 0
	for _, filter := range filters {
		size += len(filter.literals)
		for _, literal := range filter.literals {
			maximumLiteralBytes = max(maximumLiteralBytes, len(literal))
			if _, exists := seen[literal]; exists {
				continue
			}
			seen[literal] = struct{}{}
			literals = append(literals, literal)
		}
	}
	if len(literals) == 0 {
		return make(map[string]bool)
	}
	if maximumLiteralBytes >= largeUnitChunkBytes {
		return buildRulePrefilterCache(strings.ToLower(value), filters...)
	}
	overlap := max(largeUnitChunkOverlapBytes, maximumLiteralBytes)
	windows := largeUnitWindows(len(value), overlap)
	chunkCaches := make([]map[string]bool, len(windows))
	runLargeUnitParallel(len(windows), func(index int) {
		window := windows[index]
		chunkCaches[index] = buildRulePrefilterCache(
			strings.ToLower(value[window.start:window.end]),
			filters...,
		)
	})
	cache := make(map[string]bool, size)
	for _, chunkCache := range chunkCaches {
		for literal, found := range chunkCache {
			if found {
				cache[literal] = true
			}
		}
	}
	return cache
}

func analyzeLargeUnitMatches(
	candidates []rule,
	view matchView,
	unit Unit,
) []Match {
	perRule := make([][]Match, len(candidates))
	fullRuleIndexes := make([]int, 0, len(candidates))
	chunkRuleIndexes := make([]int, 0, len(candidates))
	for index, candidate := range candidates {
		if candidate.maxMatchBytes < 0 ||
			candidate.maxMatchBytes+2*largeUnitContextPadding >=
				largeUnitChunkOverlapBytes {
			fullRuleIndexes = append(fullRuleIndexes, index)
			continue
		}
		chunkRuleIndexes = append(chunkRuleIndexes, index)
	}
	for _, index := range fullRuleIndexes {
		perRule[index] = analyzeRuleText(
			candidates[index], view.text, view, unit, 0, 0,
		)
	}

	windows := largeUnitWindows(len(view.text), largeUnitChunkOverlapBytes)
	tasks := make([]largeUnitMatchTask, 0, len(chunkRuleIndexes)*len(windows))
	for _, ruleIndex := range chunkRuleIndexes {
		for windowIndex := range windows {
			tasks = append(tasks, largeUnitMatchTask{
				ruleIndex: ruleIndex, windowIndex: windowIndex,
			})
		}
	}
	taskMatches := make([][]Match, len(tasks))
	runLargeUnitParallel(len(tasks), func(index int) {
		task := tasks[index]
		window := windows[task.windowIndex]
		taskMatches[index] = analyzeRuleText(
			candidates[task.ruleIndex],
			view.text[window.start:window.end],
			view, unit, window.start, largeUnitContextPadding,
		)
	})

	for index, task := range tasks {
		if len(taskMatches[index]) == 0 {
			continue
		}
		perRule[task.ruleIndex] = append(
			perRule[task.ruleIndex], taskMatches[index]...,
		)
	}
	matches := make([]Match, 0)
	for _, ruleMatches := range perRule {
		sort.SliceStable(ruleMatches, func(left, right int) bool {
			if ruleMatches[left].StartByte != ruleMatches[right].StartByte {
				return ruleMatches[left].StartByte < ruleMatches[right].StartByte
			}
			return ruleMatches[left].EndByte > ruleMatches[right].EndByte
		})
		seen := make(map[[2]int]struct{}, len(ruleMatches))
		for _, match := range ruleMatches {
			key := [2]int{match.StartByte, match.EndByte}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			matches = append(matches, match)
		}
	}
	return matches
}
