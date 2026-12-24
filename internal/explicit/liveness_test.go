package explicit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLivezIsIndependentFromGatewayReadiness(t *testing.T) {
	proxy := &Proxy{}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://guard/livez", nil)
	request.Host = ""
	request.URL.Host = ""

	proxy.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("livez status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if body := recorder.Body.String(); body != "{\"status\":\"alive\"}\n" {
		t.Fatalf("livez body = %q", body)
	}
}

func TestLivezReportsRunningSoftwareVersion(t *testing.T) {
	proxy := &Proxy{config: Config{SoftwareVersion: "0.1.87"}}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://guard/livez", nil)
	request.Host = ""
	request.URL.Host = ""

	proxy.ServeHTTP(recorder, request)

	var payload struct {
		Status  string `json:"status"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || payload.Status != "alive" ||
		payload.Version != "0.1.87" {
		t.Fatalf(
			"livez status=%d payload=%+v",
			recorder.Code, payload,
		)
	}
}
