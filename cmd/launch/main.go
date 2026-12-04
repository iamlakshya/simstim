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

	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/version"
)

type response = launch.Response

func errResp(msg string) response {
	return response{OK: false, Error: msg}
}

func errCodeResp(code, msg string) response {
	return response{OK: false, Code: code, Error: msg}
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
	version.Resolve()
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
	br := bufio.NewReaderSize(newInputDeadlineReader(in, cfg.inputTimeout()), maxRequestBytes+1)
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
	case opStore:
		return handleStore(cfg, br, req.Store)
	case opPrepare:
		return handlePrepare(cfg, req.Prepare)
	case opStart:
		return handleStart(cfg, req.Start)
	case opKill:
		return handleKill(cfg, req.Kill)
	case opCopy:
		return handleCopy(cfg, req.Copy)
	case opDestroy:
		return handleDestroy(cfg, req.Destroy)
	case opPrune:
		return handlePrune(cfg, req.Prune)
	case opSlots:
		return handleSlots(cfg)
	default:
		return errResp("unknown op")
	}
}
