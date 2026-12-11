// A static Go main whose goroutine reads an os.Pipe through Go's epoll
// netpoller while another goroutine sleeps and writes (#3901 Runtime P0-1).
// Without shared IPC custody resume on Soft A64, waking the netpoller's
// epoll_pwait crashes the carrier on ZoneWaitEnding::Custody.
package main

import (
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	r, w, err := os.Pipe()
	if err != nil {
		os.Exit(91)
	}
	done := make(chan string, 1)
	go func() {
		buf, err := io.ReadAll(r)
		if err != nil {
			os.Exit(92)
		}
		done <- string(buf)
	}()
	time.Sleep(25 * time.Millisecond)
	if _, err := w.Write([]byte("netpoller")); err != nil {
		os.Exit(93)
	}
	if err := w.Close(); err != nil {
		os.Exit(94)
	}
	got := <-done
	if got != "netpoller" {
		os.Exit(95)
	}
	fmt.Printf("pipe=%s\n", got)
}
