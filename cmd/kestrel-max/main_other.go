//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("Kestrel Max desktop GUI is only supported on Windows.")
}
