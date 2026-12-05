// Package seccomp compiles host-ABI-guarded Linux seccomp-bpf policies using
// per-rule staged assembly so conditional syscall checks never clobber the BPF
// accumulator across rules. It builds only on Linux; this file keeps the
// package present on other systems so tools that walk every package work.
package seccomp
