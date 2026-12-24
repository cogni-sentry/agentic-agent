package explicit

import (
	"net"
	"testing"
)

func TestIsAddressInUseErrorRecognizesWindowsSocketConflict(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address := listener.Addr().(*net.TCPAddr)
	dialer := &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: address.Port},
	}
	connection, err := dialer.Dial("tcp4", address.String())
	if connection != nil {
		_ = connection.Close()
	}
	if err == nil {
		t.Fatal("dial with the listener's occupied source port unexpectedly succeeded")
	}
	if !isAddressInUseError(err) {
		t.Fatalf("source-port conflict error=%T %v was not recognized", err, err)
	}
}
