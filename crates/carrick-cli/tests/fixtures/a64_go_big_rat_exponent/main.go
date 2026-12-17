// A static Go main that parses the huge-exponent rationals of Go's
// math/big TestIssue45910 (BSD-licensed Go; inputs only), for the soft A64
// CLI venue (#4172). On #4172's 5aed4caf2b the soft A64 go-math_big row
// made no progress for 332 s at exactly this test (run 49965650247) while
// every earlier test passed: 10^1000000 is a ~3.3 Mbit nat, so the runtime
// grows its heap by tens of MiB, touches fresh pages from several threads
// and the GC frees and reuses them. Each case prints one line so a stall
// names the case it stopped in.
package main

import (
	"fmt"
	"math/big"
	"os"
)

func main() {
	cases := []struct {
		input string
		want  bool
	}{
		{"1e-1000001", false},
		{"1e-1000000", true},
		{"1e+1000000", true},
		{"1e+1000001", false},
		{"0p1000000000000", true},
		{"1p-10000001", false},
		{"1p-10000000", true},
		{"1p+10000000", true},
		{"1p+10000001", false},
		{"1.770p02041010010011001001", false},
	}
	for _, c := range cases {
		_, ok := new(big.Rat).SetString(c.input)
		fmt.Printf("%s ok=%v\n", c.input, ok)
		if ok != c.want {
			fmt.Printf("%s: got %v want %v\n", c.input, ok, c.want)
			os.Exit(1)
		}
	}
	fmt.Println("rat exponents done")
}
