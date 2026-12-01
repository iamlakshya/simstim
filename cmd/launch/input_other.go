//go:build !linux

package main

import (
	"os"
	"time"
)

func waitFileReadable(*os.File, time.Duration) (bool, error) {
	return false, nil
}
