package flowid

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"time"
)

func New() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func NewFallback() string {
	value, err := New()
	if err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return value
}
