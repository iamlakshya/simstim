// Command launch is the optional root-owned slot launcher (isolation spec
// 14.4.6, 14.9.2, 21.9, decision 0043). Invoked via a single argument-less
// sudoers rule, it reads one bounded JSON request on stdin (at most 64 KiB)
// followed by any declared payload bytes, and writes one JSON response line.
package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"runtime"

	"github.com/iamlakshya/simstim/internal/client/helpers"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/version"
)

// Config parameterises the launcher's runtime identity and target install path
// so unit tests can exercise every path without root privileges.
type Config struct {
	CurrentVersion string
	Arch           string
	TargetPath     string
	Signers        string
	Namespace      string
}

func defaultConfig() Config {
	return Config{
		CurrentVersion: version.Version,
		Arch:           runtime.GOARCH,
		TargetPath:     supply.LaunchInstallPath(),
		Signers:        helpers.ReleaseSigners,
		Namespace:      supply.LaunchNamespace(),
	}
}

type response struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Version string `json:"version,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

func errResp(msg string) response {
	return response{OK: false, Error: msg}
}

func writeResponse(w io.Writer, resp response) {
	raw, err := json.Marshal(resp)
	if err != nil {
		_, _ = io.WriteString(w, "{\"ok\":false,\"error\":\"encode response failed\"}\n")
		return
	}
	raw = append(raw, '\n')
	_, _ = w.Write(raw)
}

func main() {
	os.Exit(runMain(defaultConfig(), os.Args[1:], os.Stdin, os.Stdout))
}

func runMain(cfg Config, args []string, in io.Reader, out io.Writer) int {
	// Defence in depth matching the sudoers "" rule: accept zero arguments.
	if len(args) > 0 {
		writeResponse(out, errResp("launcher accepts no arguments"))
		return 1
	}
	resp := handleInput(cfg, in)
	writeResponse(out, resp)
	if !resp.OK {
		return 1
	}
	return 0
}

func handleInput(cfg Config, in io.Reader) response {
	br := bufio.NewReaderSize(in, maxRequestBytes+1)
	line, err := readRequestLine(br)
	if err != nil {
		return errResp(err.Error())
	}
	req, err := parseRequest(line)
	if err != nil {
		return errResp(err.Error())
	}
	switch req.Op {
	case opUpdate:
		return handleUpdate(cfg, br, req.Update)
	case opStore, opStart, opKill, opCopy, opDestroy, opPrune, opSlots:
		return errResp("op " + req.Op + " requires slot accounts (not enabled yet)")
	default:
		return errResp("unknown op")
	}
}
