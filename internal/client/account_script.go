package client

import (
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
)

// AccountScriptPlan is the reviewable Linux shell script and exact undo script
// that prepare a dedicated, restricted login account and sshd drop-in on a
// machine before adding it with host add --host-key (decision 0065).
type AccountScriptPlan struct {
	HostName     string
	Account      string
	DropInPath   string
	StateDir     string
	UndoPath     string
	DropIn       string
	Script       string
	UndoScript   string
	ScriptSHA256 string
}

// AccountDropInPath returns the sshd drop-in path for account. The default
// account uses 00-<brand>.conf; a custom account uses 00-<brand>-<account>.conf
// so multiple accounts do not clobber one another while still sorting first.
func AccountDropInPath(account string) string {
	if account == "" || account == brand.Name {
		return fmt.Sprintf("/etc/ssh/sshd_config.d/00-%s.conf", brand.Name)
	}
	return fmt.Sprintf("/etc/ssh/sshd_config.d/00-%s-%s.conf", brand.Name, account)
}

// AccountScriptFileName returns the suggested filename for saving the account
// setup script for hostName.
func AccountScriptFileName(hostName string) string {
	return fmt.Sprintf("%s-account-%s.sh", brand.Name, sanitizeHostFilename(hostName))
}

// BuildAccountScript generates an idempotent POSIX /bin/sh script that creates
// or reuses a dedicated non-root Linux account, installs an optional public key
// with restrict,pty,port-forwarding, writes and verifies a hardened sshd
// drop-in with sshd -t and sshd -T -C, turns on systemd linger when active, and
// writes an exact undo script before making any change (decision 0065).
func BuildAccountScript(hostName, account string) (AccountScriptPlan, error) {
	if !ValidHostName(hostName) {
		return AccountScriptPlan{}, fmt.Errorf("refused invalid host name %q", hostName)
	}
	if account == "" {
		account = brand.Name
	}
	if !validRootStepUser(account) {
		return AccountScriptPlan{}, fmt.Errorf("refused invalid account name %q", account)
	}

	rootBase := "/var/lib/" + brand.Name
	accountBase := rootBase + "/account"
	stateDir := accountBase + "/" + account
	undoPath := stateDir + "/undo.sh"
	dropInPath := AccountDropInPath(account)

	dropIn := buildAccountDropIn(account, undoPath)
	undoScript := buildAccountUndoScript(account, dropInPath, rootBase, accountBase, stateDir)
	script := buildAccountSetupScript(hostName, account, dropInPath, rootBase, accountBase, stateDir, undoPath, dropIn, undoScript)

	return AccountScriptPlan{
		HostName:     hostName,
		Account:      account,
		DropInPath:   dropInPath,
		StateDir:     stateDir,
		UndoPath:     undoPath,
		DropIn:       dropIn,
		Script:       script,
		UndoScript:   undoScript,
		ScriptSHA256: ScriptSHA256(script),
	}, nil
}

func buildAccountDropIn(account, undoPath string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Managed by %s for account %s.\n", brand.DisplayName, account)
	fmt.Fprintf(&b, "# Undo: sudo sh %s\n", undoPath)
	fmt.Fprintf(&b, "Match User %s\n", account)
	b.WriteString("    PubkeyAuthentication yes\n")
	b.WriteString("    AuthenticationMethods publickey\n")
	b.WriteString("    AuthorizedKeysFile .ssh/authorized_keys\n")
	b.WriteString("    AllowTcpForwarding local\n")
	b.WriteString("    AllowStreamLocalForwarding local\n")
	b.WriteString("    PermitListen none\n")
	b.WriteString("    PermitTunnel no\n")
	b.WriteString("    AllowAgentForwarding no\n")
	b.WriteString("    X11Forwarding no\n")
	b.WriteString("    PermitUserRC no\n")
	return b.String()
}

// appendAccountShellHelpers emits shared POSIX shell helpers for error
// reporting, per-account locking, sshd discovery/reload, root-state trust
// validation, user-owned ~/.ssh safety checks and privilege drop.
func appendAccountShellHelpers(b *strings.Builder) {
	b.WriteString("die() {\n")
	b.WriteString("    printf 'Error: %s\\n\\nTry: %s\\n' \"$1\" \"$2\" >&2\n")
	b.WriteString("    exit 1\n")
	b.WriteString("}\n\n")

	b.WriteString("find_sshd() {\n")
	b.WriteString("    SSHD_BIN=$(command -v sshd 2>/dev/null || true)\n")
	b.WriteString("    if [ -z \"$SSHD_BIN\" ] && [ -x /usr/sbin/sshd ]; then SSHD_BIN=/usr/sbin/sshd; fi\n")
	b.WriteString("    if [ -z \"$SSHD_BIN\" ] && [ -x /sbin/sshd ]; then SSHD_BIN=/sbin/sshd; fi\n")
	b.WriteString("}\n\n")

	b.WriteString("reload_sshd() {\n")
	b.WriteString("    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n")
	b.WriteString("        if systemctl is-active --quiet ssh.service 9>&- 2>/dev/null; then\n")
	b.WriteString("            systemctl reload ssh.service 9>&- || die \"could not reload ssh.service\" \"Check 'systemctl status ssh.service' and reload sshd manually.\"\n")
	b.WriteString("        elif systemctl is-active --quiet sshd.service 9>&- 2>/dev/null; then\n")
	b.WriteString("            systemctl reload sshd.service 9>&- || die \"could not reload sshd.service\" \"Check 'systemctl status sshd.service' and reload sshd manually.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("    elif command -v service >/dev/null 2>&1; then\n")
	b.WriteString("        if service ssh status 9>&- >/dev/null 2>&1; then\n")
	b.WriteString("            service ssh reload 9>&- || die \"could not reload ssh service\" \"Check 'service ssh status' and reload sshd manually.\"\n")
	b.WriteString("        elif service sshd status 9>&- >/dev/null 2>&1; then\n")
	b.WriteString("            service sshd reload 9>&- || die \"could not reload sshd service\" \"Check 'service sshd status' and reload sshd manually.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("    fi\n")
	b.WriteString("}\n\n")

	b.WriteString("LOCK_FILE=\"$ACCOUNT_BASE/.$ACCOUNT.lock\"\n")
	b.WriteString("LOCK_DIR=\"$ACCOUNT_BASE/.$ACCOUNT.lock.d\"\n")
	b.WriteString("LOCK_HELD=0\n")
	b.WriteString("LOCK_MODE=\"\"\n")
	b.WriteString("release_lock() {\n")
	b.WriteString("    if [ \"$LOCK_HELD\" = \"1\" ]; then\n")
	b.WriteString("        LOCK_HELD=0\n")
	b.WriteString("        rm -f -- \"$STATE_FILE.new\" \"$DROPIN.new\" 2>/dev/null || true\n")
	b.WriteString("        if [ -n \"${UNDO_SCRIPT:-}\" ]; then rm -f -- \"$UNDO_SCRIPT.new\" 2>/dev/null || true; fi\n")
	b.WriteString("        if [ -n \"${DROPIN_PREV:-}\" ]; then rm -f -- \"$DROPIN_PREV\" 2>/dev/null || true; fi\n")
	b.WriteString("        if [ -n \"${TMP_KEYS:-}\" ]; then rm -f -- \"$TMP_KEYS\" 2>/dev/null || true; fi\n")
	b.WriteString("        if [ \"$LOCK_MODE\" = \"flock\" ]; then\n")
	b.WriteString("            exec 9>&-\n")
	b.WriteString("        elif [ \"$LOCK_MODE\" = \"mkdir\" ]; then\n")
	b.WriteString("            rmdir \"$LOCK_DIR\" 2>/dev/null || true\n")
	b.WriteString("            rmdir \"$ACCOUNT_BASE\" \"$ROOT_BASE\" 2>/dev/null || true\n")
	b.WriteString("        fi\n")
	b.WriteString("    fi\n")
	b.WriteString("}\n\n")

	b.WriteString("acquire_lock() {\n")
	b.WriteString("    for _p in \"$ROOT_BASE\" \"$ACCOUNT_BASE\"; do\n")
	b.WriteString("        if [ -L \"$_p\" ] || { [ -e \"$_p\" ] && [ ! -d \"$_p\" ]; }; then\n")
	b.WriteString("            die \"refusing unsafe state path $_p\" \"Remove the unexpected file or symlink at $_p and run this script again.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("        if [ -d \"$_p\" ] && [ -n \"$(find \"$_p\" -prune \\( ! -user 0 -o -perm -0020 -o -perm -0002 \\) 2>/dev/null)\" ]; then\n")
	b.WriteString("            die \"refusing $_p: must be owned by root and not group- or world-writable\" \"Run: sudo chown root:root $_p && sudo chmod 0755 $_p\"\n")
	b.WriteString("        fi\n")
	b.WriteString("    done\n")
	b.WriteString("    install -d -m 0755 -o root -g root \"$ROOT_BASE\" \"$ACCOUNT_BASE\"\n")
	b.WriteString("    if command -v flock >/dev/null 2>&1; then\n")
	b.WriteString("        if [ -L \"$LOCK_FILE\" ] || { [ -e \"$LOCK_FILE\" ] && [ ! -f \"$LOCK_FILE\" ]; }; then\n")
	b.WriteString("            die \"refusing unsafe lock file $LOCK_FILE\" \"Remove $LOCK_FILE and run this script again.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("        if [ -f \"$LOCK_FILE\" ] && [ -n \"$(find \"$LOCK_FILE\" -prune \\( ! -user 0 -o -perm -0020 -o -perm -0002 \\) 2>/dev/null)\" ]; then\n")
	b.WriteString("            die \"refusing $LOCK_FILE: must be owned by root and not group- or world-writable\" \"Remove $LOCK_FILE and run this script again.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("        ( umask 077; : >> \"$LOCK_FILE\" )\n")
	b.WriteString("        chown root:root \"$LOCK_FILE\"\n")
	b.WriteString("        chmod 0600 \"$LOCK_FILE\"\n")
	b.WriteString("        exec 9>>\"$LOCK_FILE\"\n")
	b.WriteString("        if ! flock -n 9; then\n")
	b.WriteString("            exec 9>&-\n")
	b.WriteString("            die \"another setup or undo is already running for account $ACCOUNT\" \"Wait for the other script to finish, then run this script again.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("        LOCK_HELD=1\n")
	b.WriteString("        LOCK_MODE=flock\n")
	b.WriteString("    else\n")
	b.WriteString("        if [ -L \"$LOCK_DIR\" ]; then\n")
	b.WriteString("            die \"refusing unsafe lock path $LOCK_DIR\" \"Remove $LOCK_DIR and run this script again.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("        if ! mkdir \"$LOCK_DIR\" 2>/dev/null; then\n")
	b.WriteString("            die \"another setup or undo is already running for account $ACCOUNT\" \"Wait for the other script to finish, or remove $LOCK_DIR if a previous run crashed.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("        chmod 0700 \"$LOCK_DIR\"\n")
	b.WriteString("        LOCK_HELD=1\n")
	b.WriteString("        LOCK_MODE=mkdir\n")
	b.WriteString("    fi\n")
	b.WriteString("    trap release_lock EXIT\n")
	b.WriteString("    trap 'release_lock; exit 130' INT\n")
	b.WriteString("    trap 'release_lock; exit 143' TERM\n")
	b.WriteString("    trap 'release_lock; exit 129' HUP\n")
	b.WriteString("}\n\n")

	b.WriteString("check_root_state_trust() {\n")
	b.WriteString("    for _p in \"$ROOT_BASE\" \"$ACCOUNT_BASE\" \"$STATE_DIR\"; do\n")
	b.WriteString("        if [ -L \"$_p\" ] || { [ -e \"$_p\" ] && [ ! -d \"$_p\" ]; }; then\n")
	b.WriteString("            die \"refusing unsafe state path $_p\" \"Remove the unexpected file or symlink at $_p and run this script again.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("    done\n")
	b.WriteString("    if [ -e \"$STATE_FILE\" ] || [ -L \"$STATE_FILE\" ]; then\n")
	b.WriteString("        if [ -L \"$STATE_FILE\" ] || [ ! -f \"$STATE_FILE\" ]; then\n")
	b.WriteString("            die \"refusing unsafe state file $STATE_FILE\" \"Inspect and remove $STATE_FILE, then run this script again.\"\n")
	b.WriteString("        fi\n")
	b.WriteString("        if [ -n \"$(find \"$STATE_DIR\" \"$STATE_FILE\" -prune \\( ! -user 0 -o -perm -0020 -o -perm -0002 \\) 2>/dev/null)\" ]; then\n")
	b.WriteString("            die \"refusing $STATE_DIR: must be owned by root and not group- or world-writable\" \"Run: sudo chown -R root:root $STATE_DIR && sudo chmod 0700 $STATE_DIR\"\n")
	b.WriteString("        fi\n")
	b.WriteString("    elif [ -d \"$STATE_DIR\" ]; then\n")
	b.WriteString("        if [ -n \"$(find \"$STATE_DIR\" -prune \\( ! -user 0 -o -perm -0020 -o -perm -0002 \\) 2>/dev/null)\" ]; then\n")
	b.WriteString("            die \"refusing $STATE_DIR: must be owned by root and not group- or world-writable\" \"Run: sudo chown root:root $STATE_DIR && sudo chmod 0700 $STATE_DIR\"\n")
	b.WriteString("        fi\n")
	b.WriteString("    fi\n")
	b.WriteString("}\n\n")

	b.WriteString("check_user_ssh_paths() {\n")
	b.WriteString("    _uid=\"$1\"\n")
	b.WriteString("    _home=\"$2\"\n")
	b.WriteString("    _ssh=\"$_home/.ssh\"\n")
	b.WriteString("    _ak=\"$_ssh/authorized_keys\"\n")
	b.WriteString("    if [ -z \"$_home\" ] || [ \"$_home\" = \"/\" ] || [ -L \"$_home\" ] || [ ! -d \"$_home\" ]; then\n")
	b.WriteString("        die \"account $ACCOUNT has no usable non-symlink home folder\" \"Fix the home directory of $ACCOUNT and run this script again.\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [ -n \"$(find \"$_home\" -prune ! -user \"$_uid\" 2>/dev/null)\" ]; then\n")
	b.WriteString("        die \"refusing home folder $_home not owned by $ACCOUNT\" \"Ensure $_home is owned by $ACCOUNT, then run this script again.\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [ -L \"$_ssh\" ] || { [ -e \"$_ssh\" ] && [ ! -d \"$_ssh\" ]; }; then\n")
	b.WriteString("        die \"refusing symlink or non-directory $_ssh\" \"Remove or replace $_ssh with a normal directory owned by $ACCOUNT.\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [ -d \"$_ssh\" ] && [ -n \"$(find \"$_ssh\" -prune ! -user \"$_uid\" 2>/dev/null)\" ]; then\n")
	b.WriteString("        die \"refusing $_ssh not owned by $ACCOUNT\" \"Run: sudo chown $ACCOUNT $_ssh && sudo chmod 0700 $_ssh\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [ -L \"$_ak\" ] || { [ -e \"$_ak\" ] && [ ! -f \"$_ak\" ]; }; then\n")
	b.WriteString("        die \"refusing symlink or non-regular file $_ak\" \"Remove or replace $_ak with a regular file owned by $ACCOUNT.\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [ -f \"$_ak\" ] && [ -n \"$(find \"$_ak\" -prune ! -user \"$_uid\" 2>/dev/null)\" ]; then\n")
	b.WriteString("        die \"refusing $_ak not owned by $ACCOUNT\" \"Run: sudo chown $ACCOUNT $_ak && sudo chmod 0600 $_ak\"\n")
	b.WriteString("    fi\n")
	b.WriteString("}\n\n")

	b.WriteString("run_as_account() {\n")
	b.WriteString("    _runuser=$(command -v runuser 2>/dev/null || true)\n")
	b.WriteString("    if [ -z \"$_runuser\" ] && [ -x /usr/sbin/runuser ]; then _runuser=/usr/sbin/runuser; fi\n")
	b.WriteString("    if [ -z \"$_runuser\" ] && [ -x /sbin/runuser ]; then _runuser=/sbin/runuser; fi\n")
	b.WriteString("    if [ -n \"$_runuser\" ]; then\n")
	b.WriteString("        \"$_runuser\" -u \"$ACCOUNT\" -- /bin/sh -eu -c \"$1\" 9>&-\n")
	b.WriteString("    else\n")
	b.WriteString("        su -s /bin/sh \"$ACCOUNT\" -c \"$1\" 9>&-\n")
	b.WriteString("    fi\n")
	b.WriteString("}\n\n")
}

func buildAccountUndoScript(account, dropInPath, rootBase, accountBase, stateDir string) string {
	var b strings.Builder
	acctQ := SingleQuotePOSIX(account)
	b.WriteString("#!/bin/sh\nset -eu\numask 022\n")
	fmt.Fprintf(&b, "# Exact undo for the %s account setup (%s). Run as root.\n\n", brand.DisplayName, account)
	fmt.Fprintf(&b, "ACCOUNT=%s\n", acctQ)
	fmt.Fprintf(&b, "DROPIN=%s\n", SingleQuotePOSIX(dropInPath))
	b.WriteString("DROPIN_DIR='/etc/ssh/sshd_config.d'\n")
	fmt.Fprintf(&b, "ROOT_BASE=%s\n", SingleQuotePOSIX(rootBase))
	fmt.Fprintf(&b, "ACCOUNT_BASE=%s\n", SingleQuotePOSIX(accountBase))
	fmt.Fprintf(&b, "STATE_DIR=%s\n", SingleQuotePOSIX(stateDir))
	b.WriteString("STATE_FILE=\"$STATE_DIR/state\"\n")
	b.WriteString("ADDED_KEYS=\"$STATE_DIR/added_keys\"\n")
	b.WriteString("DROPIN_ORIG=\"$STATE_DIR/dropin.orig\"\n\n")

	appendAccountShellHelpers(&b)

	b.WriteString("if [ \"$(id -u)\" -ne 0 ]; then\n")
	b.WriteString("    die \"run this undo script as root\" \"Run: sudo sh $0\"\n")
	b.WriteString("fi\n\n")

	b.WriteString("acquire_lock\n")
	b.WriteString("if [ ! -d \"$STATE_DIR\" ] || [ ! -f \"$STATE_FILE\" ]; then\n")
	b.WriteString("    die \"missing or invalid state in $STATE_DIR\" \"Check whether setup for $ACCOUNT was already undone.\"\n")
	b.WriteString("fi\n")
	b.WriteString("check_root_state_trust\n\n")

	b.WriteString("CREATED_ACCOUNT=0\nCREATED_GROUP=0\nCREATED_SSH_DIR=0\nCREATED_AUTH_KEYS=0\n")
	b.WriteString("CREATED_DROPIN_DIR=0\nHAD_DROPIN=0\nHAD_LINGER=0\nENABLED_LINGER=0\n")
	b.WriteString("# shellcheck disable=SC1090\n. \"$STATE_FILE\"\n\n")

	b.WriteString("find_sshd\n\n")

	b.WriteString("# 1. Atomically restore or remove the sshd drop-in and reload sshd if running.\n")
	b.WriteString("if [ \"$HAD_DROPIN\" = \"1\" ] && [ -f \"$DROPIN_ORIG\" ] && [ ! -L \"$DROPIN_ORIG\" ]; then\n")
	b.WriteString("    install -d -m 0755 -o root -g root \"$DROPIN_DIR\"\n")
	b.WriteString("    cp -p \"$DROPIN_ORIG\" \"$DROPIN.new\"\n")
	b.WriteString("    mv -f \"$DROPIN.new\" \"$DROPIN\"\n")
	b.WriteString("else\n")
	b.WriteString("    rm -f -- \"$DROPIN\"\n")
	b.WriteString("fi\n")
	b.WriteString("if [ \"$CREATED_DROPIN_DIR\" = \"1\" ]; then\n")
	b.WriteString("    rmdir \"$DROPIN_DIR\" 2>/dev/null || true\n")
	b.WriteString("fi\n")
	b.WriteString("if [ -n \"$SSHD_BIN\" ]; then\n")
	b.WriteString("    \"$SSHD_BIN\" -t 9>&- || die \"sshd -t failed after updating $DROPIN\" \"Run 'sudo $SSHD_BIN -t' to inspect and fix sshd configuration, then re-run: sudo sh $0\"\n")
	b.WriteString("    reload_sshd\n")
	b.WriteString("fi\n\n")

	b.WriteString("# 2. Disable linger only when this script enabled it.\n")
	b.WriteString("if [ \"$ENABLED_LINGER\" = \"1\" ] && [ \"$HAD_LINGER\" = \"0\" ]; then\n")
	b.WriteString("    if id -u \"$ACCOUNT\" >/dev/null 2>&1; then\n")
	b.WriteString("        if command -v loginctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n")
	b.WriteString("            loginctl disable-linger \"$ACCOUNT\" 9>&- || die \"could not disable systemd linger for $ACCOUNT\" \"Check systemd-logind and re-run: sudo sh $0\"\n")
	b.WriteString("        elif [ -f \"/var/lib/systemd/linger/$ACCOUNT\" ]; then\n")
	b.WriteString("            rm -f -- \"/var/lib/systemd/linger/$ACCOUNT\" || die \"could not remove systemd linger for $ACCOUNT\" \"Remove /var/lib/systemd/linger/$ACCOUNT and re-run: sudo sh $0\"\n")
	b.WriteString("        fi\n")
	b.WriteString("    elif [ -f \"/var/lib/systemd/linger/$ACCOUNT\" ]; then\n")
	b.WriteString("        rm -f -- \"/var/lib/systemd/linger/$ACCOUNT\" || die \"could not remove systemd linger for $ACCOUNT\" \"Remove /var/lib/systemd/linger/$ACCOUNT and re-run: sudo sh $0\"\n")
	b.WriteString("    fi\n")
	b.WriteString("fi\n\n")

	b.WriteString("# 3. Remove the account if this script created it, else remove only added keys.\n")
	b.WriteString("if [ \"$CREATED_ACCOUNT\" = \"1\" ]; then\n")
	b.WriteString("    if command -v loginctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n")
	b.WriteString("        loginctl terminate-user \"$ACCOUNT\" 9>&- 2>/dev/null || true\n")
	b.WriteString("    fi\n")
	b.WriteString("    if id -u \"$ACCOUNT\" >/dev/null 2>&1; then\n")
	b.WriteString("        _ACCT_UID=$(id -u \"$ACCOUNT\")\n")
	b.WriteString("        _account_has_procs() {\n")
	b.WriteString("            if command -v pgrep >/dev/null 2>&1; then\n")
	b.WriteString("                pgrep -u \"$ACCOUNT\" >/dev/null 2>&1\n")
	b.WriteString("                return $?\n")
	b.WriteString("            fi\n")
	b.WriteString("            for _st in /proc/[0-9]*/status; do\n")
	b.WriteString("                [ -r \"$_st\" ] || continue\n")
	b.WriteString("                if grep -Eq \"^Uid:[[:space:]]+$_ACCT_UID([[:space:]]|$)\" \"$_st\" 2>/dev/null; then\n")
	b.WriteString("                    return 0\n")
	b.WriteString("                fi\n")
	b.WriteString("            done\n")
	b.WriteString("            return 1\n")
	b.WriteString("        }\n")
	b.WriteString("        _signal_account_procs() {\n")
	b.WriteString("            _sig=\"$1\"\n")
	b.WriteString("            if command -v pkill >/dev/null 2>&1; then\n")
	b.WriteString("                pkill \"-$_sig\" -u \"$ACCOUNT\" 2>/dev/null || true\n")
	b.WriteString("                return 0\n")
	b.WriteString("            fi\n")
	b.WriteString("            for _st in /proc/[0-9]*/status; do\n")
	b.WriteString("                [ -r \"$_st\" ] || continue\n")
	b.WriteString("                if grep -Eq \"^Uid:[[:space:]]+$_ACCT_UID([[:space:]]|$)\" \"$_st\" 2>/dev/null; then\n")
	b.WriteString("                    _pid=\"${_st#/proc/}\"\n")
	b.WriteString("                    _pid=\"${_pid%/status}\"\n")
	b.WriteString("                    kill \"-$_sig\" \"$_pid\" 2>/dev/null || true\n")
	b.WriteString("                fi\n")
	b.WriteString("            done\n")
	b.WriteString("        }\n")
	b.WriteString("        if _account_has_procs; then\n")
	b.WriteString("            _signal_account_procs TERM\n")
	b.WriteString("            _tries=0\n")
	b.WriteString("            while _account_has_procs && [ \"$_tries\" -lt 10 ]; do\n")
	b.WriteString("                sleep 0.5 2>/dev/null || sleep 1\n")
	b.WriteString("                _tries=$((_tries + 1))\n")
	b.WriteString("                if [ \"$_tries\" -eq 6 ]; then\n")
	b.WriteString("                    _signal_account_procs KILL\n")
	b.WriteString("                fi\n")
	b.WriteString("            done\n")
	b.WriteString("        fi\n")
	b.WriteString("        userdel -r \"$ACCOUNT\" || die \"could not remove account $ACCOUNT\" \"Stop any remaining processes for $ACCOUNT and re-run: sudo sh $0\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [ \"$CREATED_GROUP\" = \"1\" ] && getent group \"$ACCOUNT\" >/dev/null 2>&1; then\n")
	b.WriteString("        groupdel \"$ACCOUNT\" 2>/dev/null || true\n")
	b.WriteString("    fi\n")
	b.WriteString("elif id -u \"$ACCOUNT\" >/dev/null 2>&1; then\n")
	b.WriteString("    _ACCT_UID=$(id -u \"$ACCOUNT\")\n")
	b.WriteString("    HOME_DIR=$(getent passwd \"$ACCOUNT\" | cut -d: -f6)\n")
	b.WriteString("    SSH_DIR=\"$HOME_DIR/.ssh\"\n")
	b.WriteString("    AUTH_KEYS=\"$SSH_DIR/authorized_keys\"\n")
	b.WriteString("    check_user_ssh_paths \"$_ACCT_UID\" \"$HOME_DIR\"\n")
	b.WriteString("    if [ -f \"$ADDED_KEYS\" ] && [ ! -L \"$ADDED_KEYS\" ] && [ -f \"$AUTH_KEYS\" ]; then\n")
	b.WriteString("        TMP_KEYS=$(mktemp \"$STATE_DIR/keys.XXXXXX\")\n")
	b.WriteString("        chmod 0600 \"$TMP_KEYS\"\n")
	b.WriteString("        while IFS= read -r _line || [ -n \"$_line\" ]; do\n")
	b.WriteString("            if ! grep -Fqx -- \"$_line\" \"$ADDED_KEYS\" 2>/dev/null; then\n")
	b.WriteString("                printf '%s\\n' \"$_line\" >> \"$TMP_KEYS\"\n")
	b.WriteString("            fi\n")
	b.WriteString("        done < \"$AUTH_KEYS\"\n")
	b.WriteString("        run_as_account '\n")
	b.WriteString("            set -eu\n")
	b.WriteString("            umask 077\n")
	fmt.Fprintf(&b, "            _home=$(getent passwd %s | cut -d: -f6)\n", account)
	b.WriteString("            [ -n \"$_home\" ] && [ \"$_home\" != \"/\" ] && [ -d \"$_home\" ] && [ ! -L \"$_home\" ]\n")
	b.WriteString("            _ssh=\"$_home/.ssh\"\n")
	b.WriteString("            _ak=\"$_ssh/authorized_keys\"\n")
	b.WriteString("            if [ -L \"$_ssh\" ] || [ ! -d \"$_ssh\" ] || [ -L \"$_ak\" ] || [ ! -f \"$_ak\" ]; then\n")
	b.WriteString("                printf \"Error: refusing symlink or unexpected path in %s\\n\\nTry: Inspect %s and fix its ownership and type, then re-run undo.\\n\" \"$_ssh\" \"$_ssh\" >&2\n")
	b.WriteString("                exit 1\n")
	b.WriteString("            fi\n")
	b.WriteString("            _tmp=$(mktemp \"$_ssh/.authorized_keys.XXXXXX\")\n")
	b.WriteString("            cat > \"$_tmp\"\n")
	b.WriteString("            chmod 0600 \"$_tmp\"\n")
	b.WriteString("            mv -f \"$_tmp\" \"$_ak\"\n")
	b.WriteString("        ' < \"$TMP_KEYS\" || die \"could not update $AUTH_KEYS\" \"Inspect $AUTH_KEYS and re-run: sudo sh $0\"\n")
	b.WriteString("        rm -f -- \"$TMP_KEYS\"\n")
	b.WriteString("        TMP_KEYS=\"\"\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [ \"$CREATED_AUTH_KEYS\" = \"1\" ] && [ -f \"$AUTH_KEYS\" ] && [ ! -s \"$AUTH_KEYS\" ]; then\n")
	b.WriteString("        run_as_account '\n")
	b.WriteString("            set -eu\n")
	fmt.Fprintf(&b, "            _home=$(getent passwd %s | cut -d: -f6)\n", account)
	b.WriteString("            _ssh=\"$_home/.ssh\"\n")
	b.WriteString("            _ak=\"$_ssh/authorized_keys\"\n")
	b.WriteString("            if [ ! -L \"$_home\" ] && [ ! -L \"$_ssh\" ] && [ ! -L \"$_ak\" ] && [ -f \"$_ak\" ] && [ ! -s \"$_ak\" ]; then\n")
	b.WriteString("                rm -f -- \"$_ak\"\n")
	b.WriteString("            fi\n")
	b.WriteString("        '\n")
	b.WriteString("    fi\n")
	b.WriteString("    if [ \"$CREATED_SSH_DIR\" = \"1\" ] && [ -d \"$SSH_DIR\" ]; then\n")
	b.WriteString("        run_as_account '\n")
	b.WriteString("            set -eu\n")
	fmt.Fprintf(&b, "            _home=$(getent passwd %s | cut -d: -f6)\n", account)
	b.WriteString("            _ssh=\"$_home/.ssh\"\n")
	b.WriteString("            if [ ! -L \"$_home\" ] && [ ! -L \"$_ssh\" ] && [ -d \"$_ssh\" ]; then\n")
	b.WriteString("                rmdir \"$_ssh\" 2>/dev/null || true\n")
	b.WriteString("            fi\n")
	b.WriteString("        '\n")
	b.WriteString("    fi\n")
	b.WriteString("fi\n\n")

	b.WriteString("# 4. Remove the recorded state directory.\n")
	b.WriteString("rm -rf -- \"$STATE_DIR\"\n")
	b.WriteString("rmdir \"$ACCOUNT_BASE\" \"$ROOT_BASE\" 2>/dev/null || true\n")
	fmt.Fprintf(&b, "echo \"Undid %s account setup for $ACCOUNT.\"\n", brand.DisplayName)
	b.WriteString("exit 0\n")
	return b.String()
}
