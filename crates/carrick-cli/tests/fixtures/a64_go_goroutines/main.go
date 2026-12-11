// A static Go main with goroutines and time.Sleep, for the soft A64 CLI
// venue (#3901). The Go runtime starts OS threads at startup (sysmon, GC
// workers) and more for the sleeping goroutines' timers, so it exits 0
// only where thread clone, futex wakes across threads and timers work.
package main

import (
	"fmt"
	"sync"
	"time"
)

func main() {
	var wg sync.WaitGroup
	sums := make(chan int, 4)
	for i := 1; i <= 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			time.Sleep(time.Duration(n) * 5 * time.Millisecond)
			sums <- n
		}(i)
	}
	wg.Wait()
	close(sums)
	total := 0
	for n := range sums {
		total += n
	}
	fmt.Printf("goroutines sum=%d\n", total)
}
