package wallpins

import (
	"fmt"
	"strings"
)

// Distribution AppArmor profile paths for bubblewrap on Ubuntu 24.04+.
const (
	AppArmorBwrapRestrict = "/etc/apparmor.d/bwrap-userns-restrict"
	AppArmorBwrapPlain    = "/etc/apparmor.d/bwrap"
	AppArmorBwrapExtra    = "/usr/share/apparmor/extra-profiles/bwrap-userns-restrict"
)

// AppArmorFallbackCmd returns the one-time sudo command that installs and loads
// Ubuntu's distribution bubblewrap AppArmor profile (spec H7, decision 0053).
func AppArmorFallbackCmd() string {
	return AppArmorInstallCmd(false, false)
}

// AppArmorInstallCmd returns the single sudo command that installs any missing
// apt packages and loads Ubuntu's bubblewrap AppArmor profile.
func AppArmorInstallCmd(needBwrap, hasExtraProfile bool) string {
	pkgs := appArmorInstallPackages(needBwrap, hasExtraProfile)
	var steps []string
	if len(pkgs) > 0 {
		steps = append(steps, "apt-get update && apt-get install -y "+strings.Join(pkgs, " "))
	}
	steps = append(steps,
		fmt.Sprintf("install -m 0644 %s %s", AppArmorBwrapExtra, AppArmorBwrapRestrict),
		"apparmor_parser -r "+AppArmorBwrapRestrict,
	)
	return "sudo sh -c '" + strings.Join(steps, " && ") + "'"
}

// UbuntuProvisionScript returns a root shell script that installs bubblewrap
// and loads Ubuntu's distribution bubblewrap AppArmor profile, reusing the
// exact same packages and profile paths as H7's one-time sudo step.
func UbuntuProvisionScript() string {
	pkgs := strings.Join(appArmorInstallPackages(true, false), " ")
	return strings.Join([]string{
		"#!/bin/sh",
		"set -eux",
		"export DEBIAN_FRONTEND=noninteractive",
		"apt-get update && apt-get install -y " + pkgs,
		fmt.Sprintf("if [ ! -f %s ] && [ ! -f %s ] && [ -f %s ]; then", AppArmorBwrapRestrict, AppArmorBwrapPlain, AppArmorBwrapExtra),
		fmt.Sprintf("  install -m 0644 %s %s", AppArmorBwrapExtra, AppArmorBwrapRestrict),
		"fi",
		"if [ -d /sys/kernel/security/apparmor ]; then",
		fmt.Sprintf("  if [ -f %s ]; then", AppArmorBwrapRestrict),
		"    apparmor_parser -r " + AppArmorBwrapRestrict,
		fmt.Sprintf("  elif [ -f %s ]; then", AppArmorBwrapPlain),
		"    apparmor_parser -r " + AppArmorBwrapPlain,
		"  fi",
		"fi",
	}, "\n") + "\n"
}

func appArmorInstallPackages(needBwrap, hasExtraProfile bool) []string {
	var pkgs []string
	if needBwrap {
		pkgs = append(pkgs, "bubblewrap")
	}
	if !hasExtraProfile {
		pkgs = append(pkgs, "apparmor-profiles", "apparmor-utils")
	}
	return pkgs
}
