package ui

import (
	"encoding/json"
	"net/http"

	"agentic-agent/internal/proxypolicy"
)

func (server *Server) handleExternalAccess(writer http.ResponseWriter, request *http.Request) {
	if server.store == nil {
		http.Error(writer, "external access store is unavailable", http.StatusServiceUnavailable)
		return
	}
	switch request.Method {
	case http.MethodGet:
		writeControlJSON(writer, server.store.ExternalAccessSnapshot())
	case http.MethodPut, http.MethodPost:
		if !server.authorized(request) {
			http.Error(writer, "invalid control token", http.StatusForbidden)
			return
		}
		var policy proxypolicy.ExternalAccessPolicy
		decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 4<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&policy); err != nil {
			http.Error(writer, "invalid external access policy: "+err.Error(), http.StatusBadRequest)
			return
		}
		snapshot, err := server.store.SetExternalAccessLocal(policy)
		if err != nil {
			http.Error(writer, err.Error(), http.StatusBadRequest)
			return
		}
		writeControlJSON(writer, snapshot)
	case http.MethodDelete:
		if !server.authorized(request) {
			http.Error(writer, "invalid control token", http.StatusForbidden)
			return
		}
		snapshot, err := server.store.ClearExternalAccessLocal()
		if err != nil {
			http.Error(writer, err.Error(), http.StatusInternalServerError)
			return
		}
		writeControlJSON(writer, snapshot)
	default:
		writer.Header().Set("Allow", "GET, PUT, POST, DELETE")
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
	}
}
