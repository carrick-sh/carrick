// The soft lane's go-hello (#2976): a static Go binary whose runtime starts
// sysmon and its worker threads, sleeps (sysmon's usleep and the timer's
// nanosleep/futex waits, where arm64 HVF's go-hello takes its SIGSEGV), then
// prints one line.
package main

import (
	"fmt"
	"time"
)

func main() {
	time.Sleep(20 * time.Millisecond)
	fmt.Println("hello, go")
}
