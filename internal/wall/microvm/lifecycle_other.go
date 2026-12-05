//go:build !unix

package microvm

func isConnRefusedErr(error) bool { return false }

func isConnResetErr(error) bool { return false }
