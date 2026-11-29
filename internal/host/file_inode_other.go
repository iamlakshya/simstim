//go:build !unix

package host

import "os"

// fileInode is 0 on systems without inode numbers; a log reader then falls
// back to noticing that the file shrank.
func fileInode(os.FileInfo) uint64 { return 0 }
