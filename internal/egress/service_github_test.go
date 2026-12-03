package egress

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

func TestGitHubServiceRepoNamedContentsOrGitRefs(t *testing.T) {
	eng, err := NewEngine(Config{
		Session:   "box/sess1",
		SessionID: "sess1",
		Sandbox:   SandboxConfig{Preset: PresetBalanced},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	branch := brand.Name + "/sess1/feat"
	body := []byte(fmt.Sprintf(`{"branch":%q,"message":"ci","content":"e30="}`, branch))

	// Repo named "contents" writing to .github/workflows must be caught directly
	// by checkGitHubContentsWrite, not bypassed by strings.Cut("/contents/").
	sdec := eng.checkGitHubContentsWrite(
		"api.github.com", 443, http.MethodPut,
		"/repos/alice/contents/contents/.github/workflows/ci.yml",
		body, eng.SessionBranchPrefix(),
	)
	if sdec.Allowed || !strings.Contains(sdec.Why, ".github") {
		t.Fatalf("checkGitHubContentsWrite on repo named contents = %+v, want deny mentioning .github", sdec)
	}

	// Repo named "contents" writing a normal file on the session branch must be allowed.
	okDec := eng.checkGitHubContentsWrite(
		"api.github.com", 443, http.MethodPut,
		"/repos/alice/contents/contents/README.md",
		body, eng.SessionBranchPrefix(),
	)
	if !okDec.Allowed {
		t.Fatalf("checkGitHubContentsWrite normal file on repo named contents = %+v, want allow", okDec)
	}

	// Owner "git" / repo "refs": PATCH/DELETE on session branch ref must succeed.
	refPath := fmt.Sprintf("/repos/git/refs/git/refs/heads/%s/sess1/feat", brand.Name)
	patchDec := eng.CheckServiceRequest("api.github.com", 443, http.MethodPatch, refPath, nil)
	if !patchDec.Allowed {
		t.Fatalf("PATCH %s = %+v, want allow", refPath, patchDec)
	}
	delDec := eng.CheckServiceRequest("api.github.com", 443, http.MethodDelete, refPath, nil)
	if !delDec.Allowed {
		t.Fatalf("DELETE %s = %+v, want allow", refPath, delDec)
	}

	// Owner "git" / repo "refs": PATCH on main must still be refused.
	mainRefPath := "/repos/git/refs/git/refs/heads/main"
	mainDec := eng.CheckServiceRequest("api.github.com", 443, http.MethodPatch, mainRefPath, nil)
	if mainDec.Allowed {
		t.Fatalf("PATCH %s = %+v, want deny", mainRefPath, mainDec)
	}
}
