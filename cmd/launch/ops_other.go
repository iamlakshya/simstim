//go:build !linux

package main

import (
	"context"
	"errors"
	"os"
)

type stubRuntimeOps struct{}

func defaultRuntimeOps() runtimeOps { return stubRuntimeOps{} }

func (stubRuntimeOps) Flock(*os.File, bool, bool) error {
	return errors.New("slot launcher requires Linux")
}

func (stubRuntimeOps) Unlock(*os.File) error {
	return errors.New("slot launcher requires Linux")
}

func (stubRuntimeOps) FileDevIno(os.FileInfo) (uint64, uint64, bool) { return 0, 0, false }
func (stubRuntimeOps) StatDevIno(string) (uint64, uint64, bool)      { return 0, 0, false }
func (stubRuntimeOps) LookupSlot(string) (slotAccount, error) {
	return slotAccount{}, errors.New("slot launcher requires Linux")
}
func (stubRuntimeOps) BootID() string { return "" }
func (stubRuntimeOps) EnsureSubCgroup(string, string) (string, uint64, uint64, error) {
	return "", 0, 0, errors.New("slot launcher requires Linux")
}
func (stubRuntimeOps) CheckCgroupVacancy(string, uint64, uint64) (bool, string) {
	return false, "slot launcher requires Linux"
}
func (stubRuntimeOps) RemoveCgroup(string, uint64, uint64) error { return nil }
func (stubRuntimeOps) KillSlotProcesses(string, int, int, string, uint64, uint64) error {
	return errors.New("slot launcher requires Linux")
}
func (stubRuntimeOps) StartJailedVMM(vmmLaunchParams, *slotLease) (int, error) {
	return 0, errors.New("slot launcher requires Linux")
}
func (stubRuntimeOps) ChownFile(*os.File, int, int) error { return nil }
func (stubRuntimeOps) CloneOrCopy(ctx context.Context, src, dst *os.File, wantSize, maxBytes int64) error {
	return sparseCopy(ctx, src, dst, wantSize, maxBytes)
}
func (stubRuntimeOps) EnsureDisk(*os.Root, string, int64, int, int) error {
	return errors.New("slot launcher requires Linux")
}
func (stubRuntimeOps) DirFSync(*os.Root) error { return nil }
