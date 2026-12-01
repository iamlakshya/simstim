// Package apparmor holds Ubuntu AppArmor profile paths, one-time sudo install
// commands and provisioning scripts for bubblewrap on Linux hosts.
package apparmor

import (
	"fmt"
	"strings"
)

// Distribution AppArmor profile paths for bubblewrap on Ubuntu 24.04+.
const (
	BwrapRestrict = "/etc/apparmor.d/bwrap-userns-restrict"
	BwrapPlain    = "/etc/apparmor.d/bwrap"
	BwrapExtra    = "/usr/share/apparmor/extra-profiles/bwrap-userns-restrict"
)

// FallbackCmd returns the one-time sudo command that installs and loads
// Ubuntu's distribution bubblewrap AppArmor profile (spec H7, decision 0053).
func FallbackCmd() string {
	return InstallCmd(false, false)
}

// InstallCmd returns the single sudo command that installs any missing apt
// packages and loads Ubuntu's bubblewrap AppArmor profile.
func InstallCmd(needBwrap, hasExtraProfile bool) string {
	pkgs := installPackages(needBwrap, hasExtraProfile)
	var steps []string
	if len(pkgs) > 0 {
		steps = append(steps, "apt-get update && apt-get install -y "+strings.Join(pkgs, " "))
	}
	steps = append(steps,
		fmt.Sprintf("install -m 0644 %s %s", BwrapExtra, BwrapRestrict),
		"apparmor_parser -r "+BwrapRestrict,
	)
	return "sudo sh -c '" + strings.Join(steps, " && ") + "'"
}

// UbuntuProvisionScript returns a root shell script that installs bubblewrap
// and loads Ubuntu's distribution bubblewrap AppArmor profile, reusing the
// exact same packages and profile paths as H7's one-time sudo step.
func UbuntuProvisionScript() string {
	pkgs := strings.Join(installPackages(true, false), " ")
	return strings.Join([]string{
		"#!/bin/sh",
		"set -eux",
		"export DEBIAN_FRONTEND=noninteractive",
		"apt-get update && apt-get install -y " + pkgs,
		fmt.Sprintf("if [ ! -f %s ] && [ ! -f %s ] && [ -f %s ]; then", BwrapRestrict, BwrapPlain, BwrapExtra),
		fmt.Sprintf("  install -m 0644 %s %s", BwrapExtra, BwrapRestrict),
		"fi",
		"if [ -d /sys/kernel/security/apparmor ]; then",
		fmt.Sprintf("  if [ -f %s ]; then", BwrapRestrict),
		"    apparmor_parser -r " + BwrapRestrict,
		fmt.Sprintf("  elif [ -f %s ]; then", BwrapPlain),
		"    apparmor_parser -r " + BwrapPlain,
		"  fi",
		"fi",
	}, "\n") + "\n"
}

func installPackages(needBwrap, hasExtraProfile bool) []string {
	var pkgs []string
	if needBwrap {
		pkgs = append(pkgs, "bubblewrap")
	}
	if !hasExtraProfile {
		pkgs = append(pkgs, "apparmor-profiles", "apparmor-utils")
	}
	return pkgs
}
