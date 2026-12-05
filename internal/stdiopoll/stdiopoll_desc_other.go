//go:build unix && !linux

package stdiopoll

func kcmpSameFile(_, _ uintptr) (same, known bool) {
	return false, false
}
