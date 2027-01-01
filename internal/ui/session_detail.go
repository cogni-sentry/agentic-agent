package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"agentic-agent/internal/sessionproto"
	"agentic-agent/internal/telemetry"
)

const (
	defaultSessionHistoryPageSize = 50
	maxSessionHistoryPageSize     = 100
	defaultAIContentPageSize      = 20
	maxAIContentPageSize          = 100
)

type sessionHistoryPage struct {
	Items    []telemetry.Session `json:"items"`
	Total    int                 `json:"total"`
	Page     int                 `json:"page"`
	PageSize int                 `json:"page_size"`
	Pages    int                 `json:"pages"`
}

type sessionAIContentPage struct {
	SessionID        string                       `json:"session_id"`
	Direction        string                       `json:"direction"`
	Model            string                       `json:"model,omitempty"`
	Format           string                       `json:"format,omitempty"`
	Stream           bool                         `json:"stream,omitempty"`
	Protocol         *sessionproto.Analysis       `json:"protocol,omitempty"`
	RequestProtocol  *sessionproto.Analysis       `json:"request_protocol,omitempty"`
	ResponseProtocol *sessionproto.Analysis       `json:"response_protocol,omitempty"`
	Messages         []telemetry.AIMessagePreview `json:"messages"`
	Tools            []string                     `json:"tools,omitempty"`
	Preview          string                       `json:"preview,omitempty"`
	Page             int                          `json:"page"`
	PageSize         int                          `json:"page_size"`
	Total            int                          `json:"total"`
	Pages            int                          `json:"pages"`
	RequestTotal     int                          `json:"request_total,omitempty"`
	ResponseTotal    int                          `json:"response_total,omitempty"`
	Truncated        bool                         `json:"truncated,omitempty"`
	CapturedAt       *time.Time                   `json:"captured_at,omitempty"`
}

func (server *Server) handleSessionHistory(
	writer http.ResponseWriter,
	request *http.Request,
	id string,
) {
	items := server.store.SessionGroupByID(id, 500)
	if len(items) == 0 {
		http.Error(writer, "session not found", http.StatusNotFound)
		return
	}
	if strings.EqualFold(
		strings.TrimSpace(request.URL.Query().Get("content")),
		"substantive",
	) {
		filtered := make([]telemetry.Session, 0, len(items))
		for index := range items {
			if telemetry.SessionHasSubstantiveAIContent(&items[index]) {
				filtered = append(filtered, items[index])
			}
		}
		items = filtered
	}
	items = prioritizeSessionConversation(items, id)
	page, pageSize := sessionPagination(
		request.URL.Query(),
		defaultSessionHistoryPageSize,
		maxSessionHistoryPageSize,
	)
	if request.URL.Query().Get("preferred") == "response" {
		if preferred := preferredResponsePage(items, id, pageSize); preferred > 0 {
			page = preferred
		}
	}
	paged, total, pages := sliceSessionPage(items, page, pageSize)
	if request.URL.Query().Get("summary") == "1" {
		for index := range paged {
			paged[index] = sessionSummary(paged[index])
		}
	}
	writeControlJSON(writer, sessionHistoryPage{
		Items:    paged,
		Total:    total,
		Page:     boundedPage(page, pages),
		PageSize: pageSize,
		Pages:    pages,
	})
}

// Agent grouping can span multiple chat conversations. Keep the turns that
// belong to the conversation being opened first, while preserving their
// existing chronological/stable order and the order of every other chat.
func prioritizeSessionConversation(items []telemetry.Session, id string) []telemetry.Session {
	currentConversation := ""
	for index := range items {
		if items[index].ID == id {
			currentConversation = strings.TrimSpace(items[index].ChatSessionID)
			break
		}
	}
	if currentConversation == "" || len(items) < 2 {
		return items
	}
	prioritized := make([]telemetry.Session, 0, len(items))
	other := make([]telemetry.Session, 0, len(items))
	for _, item := range items {
		if strings.TrimSpace(item.ChatSessionID) == currentConversation {
			prioritized = append(prioritized, item)
		} else {
			other = append(other, item)
		}
	}
	return append(prioritized, other...)
}

func preferredResponsePage(items []telemetry.Session, openedID string, pageSize int) int {
	openedConversation := ""
	for index := range items {
		if items[index].ID == openedID {
			openedConversation = strings.TrimSpace(items[index].ChatSessionID)
			break
		}
	}
	for index := len(items) - 1; index >= 0; index-- {
		// An agent group can contain several provider conversations. The
		// selected conversation is prioritized to the front of the bounded
		// history, while other conversations remain after it. Searching those
		// trailing rows can jump to an unrelated old conversation and hide the
		// tool calls from the conversation the user opened.
		if openedConversation != "" &&
			!strings.EqualFold(strings.TrimSpace(items[index].ChatSessionID), openedConversation) {
			continue
		}
		content := items[index].AIContent
		if content == nil {
			continue
		}
		hasResponse := strings.TrimSpace(content.ResponsePreview) != ""
		if !hasResponse && content.ResponseStructure != nil {
			hasResponse = len(content.ResponseStructure.Messages) > 0
		}
		if hasResponse {
			return index/pageSize + 1
		}
	}
	return 0
}

func (server *Server) handleSessionAIContent(
	writer http.ResponseWriter,
	request *http.Request,
	id string,
) {
	direction := strings.ToLower(strings.TrimSpace(request.URL.Query().Get("direction")))
	if direction == "" {
		direction = "request"
	}
	if direction != "request" && direction != "response" && direction != "timeline" {
		http.Error(writer, "direction must be request, response, or timeline", http.StatusBadRequest)
		return
	}
	session, found := server.store.SessionByID(id)
	if !found {
		http.Error(writer, "session not found", http.StatusNotFound)
		return
	}
	page, pageSize := sessionPagination(
		request.URL.Query(),
		defaultAIContentPageSize,
		maxAIContentPageSize,
	)
	result := sessionAIContentPage{
		SessionID: id,
		Direction: direction,
		Messages:  []telemetry.AIMessagePreview{},
		Page:      page,
		PageSize:  pageSize,
	}
	if session.AIContent != nil {
		result.Model = session.AIContent.Model
		result.Truncated = session.AIContent.Truncated
		if !session.AIContent.CapturedAt.IsZero() {
			capturedAt := session.AIContent.CapturedAt
			result.CapturedAt = &capturedAt
		}
		structure := session.AIContent.RequestStructure
		result.Preview = session.AIContent.RequestPreview
		if direction == "response" {
			structure = session.AIContent.ResponseStructure
			result.Preview = session.AIContent.ResponsePreview
		}
		if direction == "timeline" {
			requestStructure := session.AIContent.RequestStructure
			responseStructure := session.AIContent.ResponseStructure
			timeline := mergeAICallTimeline(requestStructure, responseStructure)
			result.RequestTotal = aiStructureMessageCount(requestStructure)
			result.ResponseTotal = max(0, len(timeline)-result.RequestTotal)
			result.Format = "timeline"
			result.Stream = (requestStructure != nil && requestStructure.Stream) ||
				(responseStructure != nil && responseStructure.Stream)
			result.Tools = aiStructureTools(requestStructure)
			result.RequestProtocol = aiStructureProtocol(requestStructure)
			result.ResponseProtocol = aiStructureProtocol(responseStructure)
			result.Total = len(timeline)
			result.Pages = pageCount(result.Total, pageSize)
			page = boundedPage(page, result.Pages)
			start, end := pageBounds(result.Total, page, pageSize)
			// Keep an empty timeline a JSON array. A nil slice serializes as
			// null and older clients read messages.length directly.
			result.Messages = append([]telemetry.AIMessagePreview{}, timeline[start:end]...)
			result.Page = page
			result.Preview = ""
			writeControlJSON(writer, result)
			return
		}
		if structure != nil {
			result.Format = structure.Format
			result.Stream = structure.Stream
			result.Protocol = aiStructureProtocol(structure)
			result.Tools = append([]string(nil), structure.Tools...)
			result.Total = len(structure.Messages)
			result.Pages = pageCount(result.Total, pageSize)
			page = boundedPage(page, result.Pages)
			start, end := pageBounds(result.Total, page, pageSize)
			result.Messages = append(result.Messages, structure.Messages[start:end]...)
			result.Page = page
			result.Preview = ""
		}
	}
	writeControlJSON(writer, result)
}

func aiStructureMessageCount(structure *telemetry.AIContentStructure) int {
	if structure == nil {
		return 0
	}
	return len(structure.Messages)
}

func aiStructureTools(structure *telemetry.AIContentStructure) []string {
	if structure == nil {
		return nil
	}
	return append([]string(nil), structure.Tools...)
}

func aiStructureProtocol(structure *telemetry.AIContentStructure) *sessionproto.Analysis {
	if structure == nil {
		return nil
	}
	return structure.Protocol.Clone()
}

// mergeAICallTimeline keeps the historical request in its original order,
// then appends the model response blocks for the current call. Older clients
// stored incremental streaming chunks as separate assistant messages, so
// adjacent plain assistant text is combined without changing tool, reasoning,
// tool-result, or user blocks.
func mergeAICallTimeline(
	request *telemetry.AIContentStructure,
	response *telemetry.AIContentStructure,
) []telemetry.AIMessagePreview {
	var timeline []telemetry.AIMessagePreview
	if request != nil {
		for _, message := range request.Messages {
			if message.Role == "message" {
				message.Role = "user"
			}
			timeline = append(timeline, message)
		}
	}
	responseStart := len(timeline)
	if response == nil {
		return timeline
	}
	for _, message := range response.Messages {
		if message.Role == "user" || message.Role == "message" {
			// Older browser captures stored the prompt echo in the response
			// structure. The request side already owns that message.
			continue
		}
		family := assistantStreamTextFamily(message)
		if family != "" && len(timeline) > responseStart &&
			family == assistantStreamTextFamily(timeline[len(timeline)-1]) {
			mergeStreamingAssistantText(&timeline[len(timeline)-1], message)
			continue
		}
		timeline = append(timeline, message)
	}
	return timeline
}

func assistantStreamTextFamily(message telemetry.AIMessagePreview) string {
	if message.Role != "assistant" ||
		len(message.ToolCalls) > 0 ||
		len(message.ToolCallDetails) > 0 ||
		strings.TrimSpace(message.Content) == "" {
		return ""
	}
	event := strings.ToLower(strings.TrimSpace(message.Event))
	switch {
	case strings.Contains(event, "reasoning") || event == "thinking":
		return "reasoning"
	case event == "",
		event == "message",
		event == "response",
		strings.Contains(event, "delta"),
		strings.Contains(event, "stream_"),
		strings.Contains(event, "content_block"),
		strings.Contains(event, "output_text"),
		strings.HasSuffix(event, ".done"),
		strings.HasSuffix(event, ".completed"):
		return "output"
	default:
		return ""
	}
}

func mergeStreamingAssistantText(
	target *telemetry.AIMessagePreview,
	next telemetry.AIMessagePreview,
) {
	existing := target.Content
	incoming := next.Content
	switch {
	case incoming == existing || strings.HasPrefix(existing, incoming):
		// Repeated or shorter cumulative snapshots add no new content.
	case strings.HasPrefix(incoming, existing):
		target.Content = incoming
	default:
		// Most providers emit deltas. Join them exactly as received; any
		// whitespace or paragraph break is already part of the chunk.
		target.Content = existing + incoming
	}
	target.Truncated = target.Truncated || next.Truncated
}

func sessionPagination(values url.Values, defaultSize, maximumSize int) (int, int) {
	page, _ := strconv.Atoi(values.Get("page"))
	if page <= 0 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(values.Get("page_size"))
	if pageSize <= 0 {
		pageSize = defaultSize
	}
	if pageSize > maximumSize {
		pageSize = maximumSize
	}
	return page, pageSize
}

func sliceSessionPage(
	items []telemetry.Session,
	page int,
	pageSize int,
) ([]telemetry.Session, int, int) {
	total := len(items)
	pages := pageCount(total, pageSize)
	page = boundedPage(page, pages)
	start, end := pageBounds(total, page, pageSize)
	// Empty history pages still encode as [] so clients can page over an
	// agent whose only legacy rows were filtered as transport evidence.
	return append([]telemetry.Session{}, items[start:end]...), total, pages
}

func pageCount(total, pageSize int) int {
	if total <= 0 || pageSize <= 0 {
		return 0
	}
	return (total + pageSize - 1) / pageSize
}

func boundedPage(page, pages int) int {
	if page <= 0 {
		page = 1
	}
	if pages > 0 && page > pages {
		page = pages
	}
	return page
}

func pageBounds(total, page, pageSize int) (int, int) {
	if total <= 0 || pageSize <= 0 {
		return 0, 0
	}
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return start, end
}

func sessionSummary(session telemetry.Session) telemetry.Session {
	if session.AIContent == nil {
		return session
	}
	content := *session.AIContent
	content.RequestStructure = nil
	content.ResponseStructure = nil
	session.AIContent = &content
	return session
}
