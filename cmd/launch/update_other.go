//go:build !unix

package main

import (
	"os"
	"time"
)

type fileIdentity struct {
	dev uint64
	ino uint64
}

func statFileIdentity(string, bool) (fileIdentity, bool)         { return fileIdentity{}, false }
func statRootFileIdentity(*os.Root, string) (fileIdentity, bool) { return fileIdentity{}, false }
func flockDirWithDeadline(*os.File, time.Time) error             { return nil }
func unlockDir(*os.File)                                         {}
