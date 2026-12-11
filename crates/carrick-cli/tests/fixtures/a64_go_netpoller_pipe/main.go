// A static Go main whose goroutines read os.Pipes through Go's epoll
// netpoller while the peer sleeps and writes (#3901 Runtime P0-1).
// Synchronizing start and exercising both directions guarantees the netpoller
// parks and resumes through ZoneWaitEnding::Custody (`ipc_custody_resumes > 0`).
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
