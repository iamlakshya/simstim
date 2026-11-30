package cli

import (
	"context"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

// resolveRemoteRepoOrigin asks the connected host for the git origin of dir via
// bridge `repo.info` with Changes=false (fast, never runs git status or hooks;
// spec 6.1, Q107). Tests may override this variable.
var resolveRemoteRepoOrigin = func(ctx context.Context, conn *client.Conn, dir string) string {
	if conn == nil || strings.TrimSpace(dir) == "" {
		return ""
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var info api.RepoInfo
	if err := conn.Call(rctx, api.OpRepoInfo, api.RepoInfoArgs{Dir: dir, Changes: false}, &info); err != nil {
		return ""
	}
	return api.NormalizeRepoOrigin(info.Origin)
}

func grantErrToUser(err error) error {
	if ple, ok := grant.IsPolicyLocked(err); ok {
		return &client.UserError{
			Msg:  ple.Message,
			Hint: ple.Hint,
			Code: "policy_locked",
			Kind: client.KindRefused,
		}
	}
	if te, ok := grant.IsTargetError(err); ok {
		kind := client.KindUsage
		switch te.Code {
		case "grant_refused", "grant_wildcard", "grant_idn", "grant_public":
			kind = client.KindRefused
		}
		return &client.UserError{
			Msg:  te.Message,
			Hint: te.Hint,
			Code: te.Code,
			Kind: kind,
		}
	}
	return err
}
