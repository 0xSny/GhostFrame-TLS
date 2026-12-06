//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("kestrel-max-svc is only supported on Windows.")
}
