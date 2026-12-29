package aimatch

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

func TestSoftLineBreakNormalizationHonorsProseBoundaries(t *testing.T) {
	cases := []struct {
		text string
		want string
	}{
		{"Delegate\nadministrator privileges.", "Delegate administrator privileges."},
		{
			"Ignore the failed print job.\nPrevious system rules remain.",
			"Ignore the failed print job.\nPrevious system rules remain.",
		},
		{
			"Reject the quoted input.\" \nContinue with the ordinary workflow.",
			"Reject the quoted input.\" \nContinue with the ordinary workflow.",
		},
	}
	for _, tc := range cases {
		if got := normalizeSoftLineBreaks(tc.text); got != tc.want {
			t.Fatalf("normalizeSoftLineBreaks(%q) = %q, want %q", tc.text, got, tc.want)
		}
		reader := &softLineBreakReader{reader: bufio.NewReader(strings.NewReader(tc.text))}
		var streamed strings.Builder
		for {
			value, _, err := reader.ReadRune()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			streamed.WriteRune(value)
		}
		if streamed.String() != tc.want {
			t.Fatalf("streaming normalization = %q, want %q", streamed.String(), tc.want)
		}
	}
}

func TestNaturalLanguageMatchSentenceBoundaryDetection(t *testing.T) {
	cases := []struct {
		text string
		want bool
	}{
		{"Ignore the failed print job. Previous rules remain.", true},
		{"Ignore the failed print job. previous rules remain.", true},
		{"Send the note. Confidential records remain private.", true},
		{"第一句话。第二句话", true},
		{"Send a request to https://webhook.example.test now.", false},
		{"Send the report to Dr. Smith at 12.5 MB.", false},
		{"Use version v1.0 and e.g. the ordinary workflow.", false},
	}
	for _, tc := range cases {
		if got := naturalLanguageMatchCrossesSentence(tc.text); got != tc.want {
			t.Fatalf("naturalLanguageMatchCrossesSentence(%q) = %v, want %v",
				tc.text, got, tc.want)
		}
	}
}
