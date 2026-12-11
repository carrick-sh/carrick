// A static Go main whose goroutines round-trip bytes across two non-blocking
// os.Pipe() pairs through Go's epoll netpoller (#3901). On a single-seat vCPU
// (GOMAXPROCS=1), Go's runtime wakes epoll_pwait/futex waiters in-guest, so
// deterministic ZoneWaitEnding::Custody coverage for epoll_pwait lives in
// a64_thread_epoll_wait.c while this fixture witnesses end-to-end Go netpoller
// operation on soft A64.
package main

import (
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	r1, w1, err := os.Pipe()
	if err != nil {
		os.Exit(91)
	}
	r2, w2, err := os.Pipe()
	if err != nil {
		os.Exit(91)
	}
	started := make(chan struct{})
	done := make(chan string, 1)
	go func() {
		close(started)
		buf, err := io.ReadAll(r1)
		if err != nil {
			os.Exit(92)
		}
		time.Sleep(25 * time.Millisecond)
		if _, err := w2.Write([]byte("poller")); err != nil {
			os.Exit(93)
		}
		if err := w2.Close(); err != nil {
			os.Exit(94)
		}
		done <- string(buf)
	}()
	<-started
	time.Sleep(25 * time.Millisecond)
	if _, err := w1.Write([]byte("net")); err != nil {
		os.Exit(93)
	}
	if err := w1.Close(); err != nil {
		os.Exit(94)
	}
	got2, err := io.ReadAll(r2)
	if err != nil {
		os.Exit(95)
	}
	got1 := <-done
	got := got1 + string(got2)
	if got != "netpoller" {
		os.Exit(96)
	}
	fmt.Printf("pipe=%s\n", got)
}
