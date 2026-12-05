//go:build linux

package guest

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func buildNLA(nlaType uint16, payload []byte) []byte {
	nlaLen := 4 + len(payload)
	padded := (nlaLen + 3) &^ 3
	buf := make([]byte, padded)
	binary.LittleEndian.PutUint16(buf[0:2], uint16(nlaLen))
	binary.LittleEndian.PutUint16(buf[2:4], nlaType)
	copy(buf[4:], payload)
	return buf
}

func TestFindMcastGroupID(t *testing.T) {
	idBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(idBytes, 42)
	entry1 := append(buildNLA(ctrlAttrMcastName, []byte("other_group\x00")), buildNLA(ctrlAttrMcastID, []byte{7, 0, 0, 0})...)
	entry2 := append(buildNLA(ctrlAttrMcastName, []byte("acpi_mc_group\x00")), buildNLA(ctrlAttrMcastID, idBytes)...)
	list := append(buildNLA(1, entry1), buildNLA(2, entry2)...)

	got, ok := findMcastGroupID(list, "acpi_mc_group")
	if !ok || got != 42 {
		t.Fatalf("findMcastGroupID(acpi_mc_group) = (%d, %v), want (42, true)", got, ok)
	}
	if _, ok := findMcastGroupID(list, "missing_group"); ok {
		t.Fatal("expected missing_group not to match")
	}
	if _, ok := findMcastGroupID([]byte{1, 0, 0}, "acpi_mc_group"); ok {
		t.Fatal("expected truncated data not to match")
	}
}

func TestWatchInputPowerButtonGlobStopJoinsWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "event0")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	// Hold a read-write descriptor open on the FIFO so O_RDONLY|O_NONBLOCK sees
	// an active writer and parks inside Go's netpoller instead of hitting EOF.
	writer, err := os.OpenFile(fifoPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	triggered := make(chan struct{}, 1)
	stop := watchInputPowerButtonGlob(filepath.Join(dir, "event*"), func() {
		triggered <- struct{}{}
	})

	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		stop()
	}()
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("watchInputPowerButtonGlob stop hung waiting for blocked input reader")
	}
	select {
	case <-triggered:
		t.Fatal("onPower unexpectedly fired on stop")
	default:
	}
	// Idempotent second stop must not panic or block.
	stop()
}

func TestWatchInputPowerButtonGlobTriggersOnKeyPower(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "event0")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	writer, err := os.OpenFile(fifoPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	triggered := make(chan struct{}, 1)
	stop := watchInputPowerButtonGlob(filepath.Join(dir, "event*"), func() {
		triggered <- struct{}{}
	})
	defer stop()

	var ev [inputEventBytes]byte
	binary.LittleEndian.PutUint16(ev[16:18], evKeyType)
	binary.LittleEndian.PutUint16(ev[18:20], keyPowerCode)
	binary.LittleEndian.PutUint32(ev[20:24], 1)
	if _, err := writer.Write(ev[:]); err != nil {
		t.Fatal(err)
	}

	select {
	case <-triggered:
	case <-time.After(2 * time.Second):
		t.Fatal("onPower was not called on EV_KEY/KEY_POWER press")
	}
}

func TestWatchACPIPowerFileTriggersAndJoinsOnStop(t *testing.T) {
	t.Run("stop joins blocked reader", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		stop := watchACPIPowerFile(r, func() {
			t.Error("onPower unexpectedly fired on stop")
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			stop()
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("watchACPIPowerFile stop hung")
		}
	})

	t.Run("triggers on button/power event", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		triggered := make(chan struct{}, 1)
		stop := watchACPIPowerFile(r, func() {
			triggered <- struct{}{}
		})
		defer stop()

		if _, err := w.WriteString("acpi button/power PBTN 00000080 00000000\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-triggered:
		case <-time.After(2 * time.Second):
			t.Fatal("onPower was not called on ACPI button/power payload")
		}
	})
}
