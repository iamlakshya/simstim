"""Pinned agent release checks in internal/agents/releases.toml (decision 0061)."""
import json

from pinswatch import files
from pinswatch.tests.support import VMM, VT, Case, Checkout

SHA = "a" * 64
SRI = "sha512-" + ("A" * 86) + "=="


class AgentPinTests(Case):
    def test_bad_agent_release_entries(self):
        cases = [
            ("version = 2\n", "internal/agents/releases.toml: version 2 is not known."),
            ('version = 1\n[[agent]]\nkind = "Bad Name"\n', 'the agent kind "Bad Name" is not a short name.'),
            ('version = 1\n[[agent]]\nkind = "claude"\nversion = "1.0"\nformat = "zip"\nbinary = "claude"\n',
             "has format = 'zip'."),
            (f'version = 1\n[[agent]]\nkind = "claude"\nversion = "1.0"\nformat = "binary"\nbinary = "claude"\n'
             f'watch = "npm"\npackage = "@anthropic-ai/claude-code"\n'
             f'[agent.platforms."linux/amd64"]\nurl = "http://example.com/c"\nsha256 = "{SHA}"\nsize = 10\n'
             f'[agent.platforms."linux/arm64"]\nurl = "https://example.com/c"\nsha256 = "{SHA}"\nsize = 10\n',
             "has a URL that is not HTTPS."),
            (f'version = 1\n[[agent]]\nkind = "claude"\nversion = "1.0"\nformat = "binary"\nbinary = "claude"\n'
             f'watch = "npm"\npackage = "@anthropic-ai/claude-code"\n'
             f'[agent.platforms."linux/amd64"]\nurl = "https://example.com/c"\nsha256 = "abcd"\nsize = 10\n'
             f'[agent.platforms."linux/arm64"]\nurl = "https://example.com/c"\nsha256 = "{SHA}"\nsize = 10\n',
             "has a sha256 that is not 64 lower-case hex characters."),
            (f'version = 1\n[[agent]]\nkind = "gemini"\nversion = "0.1.0"\nformat = "npm"\nbinary = "gemini"\n'
             f'watch = "npm"\npackage = "@google/gemini-cli"\n'
             f'[agent.tarball]\nurl = "https://registry.npmjs.org/x.tgz"\nsha256 = "{SHA}"\nsize = 10\n'
             f'entrypoint = "package/bin.js"\n',
             "has no valid sha512 integrity."),
        ]
        for text, message in cases:
            with self.subTest(message=message):
                checkout = Checkout(self, ghostty=VT)
                checkout.write(files.AGENTS, text)
                code, out = checkout.run()
                self.assertEqual(code, 1)
                self.assertIn(message, out)
                self.assert_try_lines(checkout.err)

    def test_npm_agent_osv_finding_and_version_verdict(self):
        agents = (
            '\n[[agent]]\nkind = "claude"\nversion = "2.1.0"\nformat = "binary"\nbinary = "claude"\n'
            'watch = "npm"\npackage = "@anthropic-ai/claude-code"\n'
            'upstream_url = "https://downloads.claude.ai/claude-code-releases/stable"\n'
            f'[agent.platforms."linux/amd64"]\nurl = "https://example.com/x64"\nsha256 = "{SHA}"\nsize = 100\n'
            f'[agent.platforms."linux/arm64"]\nurl = "https://example.com/arm64"\nsha256 = "{SHA}"\nsize = 100\n'
        )
        checkout = Checkout(self, ghostty=VT, agents=agents)
        checkout.net.osv_pkg[("npm", "@anthropic-ai/claude-code", "2.1.0")] = {
            "vulns": [{"id": "GHSA-9999-8888-7777"}]
        }
        code, out = checkout.run()
        self.assertEqual(code, 1)
        self.assertIn("claude (2.1.0) is in GHSA-9999-8888-7777", out)
        self.assertIn("in internal/agents/releases.toml", out)
        self.assert_try_lines(checkout.err)

        reviewed = (
            '\n[[verdict]]\nadvisory = "GHSA-9999-8888-7777"\npin = "claude"\n'
            'version = "2.1.0"\nverdict = "not-affected"\nwhy = "Checked for test."\n'
        )
        checkout = Checkout(self, ghostty=VT, agents=agents, reviewed=reviewed)
        checkout.net.osv_pkg[("npm", "@anthropic-ai/claude-code", "2.1.0")] = {
            "vulns": [{"id": "GHSA-9999-8888-7777"}]
        }
        code, out = checkout.run()
        self.assertEqual(code, 0, out)
        self.assertIn("has the verdict not-affected", out)

    def test_github_agent_pin_and_check_updates(self):
        agents = (
            '\n[[agent]]\nkind = "codex"\nversion = "0.172.0"\nformat = "tar.gz"\nbinary = "codex"\n'
            f'watch = "github"\nrepo = "openai/codex"\nref = "rust-v0.172.0"\ncommit = "{VMM}"\ntag = "rust-v{{version}}"\n'
            f'[agent.platforms."linux/amd64"]\nurl = "https://example.com/cx-x64.tar.gz"\nsha256 = "{SHA}"\nsize = 100\narchive_member = "codex"\n'
            f'[agent.platforms."linux/arm64"]\nurl = "https://example.com/cx-arm64.tar.gz"\nsha256 = "{SHA}"\nsize = 100\narchive_member = "codex"\n'
            '\n[[agent]]\nkind = "gemini"\nversion = "0.71.1"\nformat = "npm"\nbinary = "gemini"\n'
            'watch = "npm"\npackage = "@google/gemini-cli"\n'
            f'[agent.tarball]\nurl = "https://registry.npmjs.org/@google/gemini-cli/-/gemini-cli-0.71.1.tgz"\n'
            f'sha256 = "{SHA}"\nintegrity = "{SRI}"\nsize = 100\nentrypoint = "package/bundle/gemini.js"\n'
        )
        checkout = Checkout(self, ghostty=VT, agents=agents)
        checkout.net.advisories["openai/codex"] = []
        checkout.net.commits[VMM] = {"sha": VMM}
        checkout.net.refs["openai/codex"] = {
            "rust-v0.172.0": {"ref": "refs/tags/rust-v0.172.0", "object": {"sha": VMM, "type": "commit"}}
        }
        checkout.net.releases["openai/codex"] = {"tag_name": "rust-v0.173.0"}
        checkout.net.raw["https://registry.npmjs.org/@google/gemini-cli/latest"] = (
            200, json.dumps({"version": "0.71.1"}).encode()
        )
        code, out = checkout.run("--check-updates")
        self.assertEqual(code, 0, out)
        self.assertIn("codex: pinned rust-v0.172.0, upstream latest rust-v0.173.0 (update available)", out)
        self.assertIn("gemini: pinned 0.71.1 (up to date)", out)
