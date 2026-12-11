// A static Go main whose goroutines read os.Pipes while the peer sleeps and
// writes (#3901 Runtime P0-1). Locking the worker goroutine to its OS thread
// and returning without unlocking causes Go to retire that OS thread via
// SYS_exit right after waking main's blocked read(r2), forcing the host
// scheduler to resume main through ZoneWaitEnding::Custody
// (`ipc_custody_resumes > 0`).
package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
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
		runtime.LockOSThread()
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
		// Deliberately leave the OS thread locked so Go exits it via SYS_exit.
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
