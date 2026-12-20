import unittest

from agent_permission_lint import commands as c


def refs_for(command, args=None):
    cfg = {"command": command}
    if args is not None:
        cfg["args"] = args
    argv = c.server_argv(cfg, ())
    out = []
    for inv in c.invocations(argv):
        out.extend(c.package_refs(inv))
    return [(r.ecosystem, r.spec, r.problem) for r in out]


class NpmSpecTests(unittest.TestCase):
    def test_npm_specs(self):
        cases = {
            "pkg": "no version",
            "@scope/pkg": "no version",
            "pkg@1.2.3": None,
            "@scope/pkg@1.2.3": None,
            "@scope/pkg@latest": "floating tag 'latest'",
            "pkg@^1.2.0": "version range or tag '^1.2.0'",
            "pkg@1": "version range or tag '1'",
            "./local/server": None,
            "github:org/repo": "git or URL source without a commit hash",
            "github:org/repo#" + "a" * 40: None,
        }
        for spec, expected in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(c.npm_spec_problem(spec), expected)

    def test_python_specs(self):
        self.assertIsNone(c.python_spec_problem("mcp-server-fetch==2025.4.7"))
        self.assertEqual(c.python_spec_problem("mcp-server-fetch"), "no version")
        self.assertEqual(c.python_spec_problem("pkg>=1.0"), "version range")
        self.assertEqual(c.python_spec_problem("pkg==1.*"), "version range")
        self.assertIsNone(c.python_spec_problem("pkg@1.2.3", at_version_allowed=True))
        self.assertEqual(c.python_spec_problem("pkg@latest", at_version_allowed=True), "floating tag 'latest'")
        self.assertIsNone(c.python_spec_problem("git+https://github.com/o/r@" + "b" * 40))
        self.assertEqual(c.python_spec_problem("git+https://github.com/o/r@main"), "git or URL source without a commit hash")

    def test_images(self):
        self.assertEqual(c.image_problem("mcp/postgres"), "no tag (defaults to 'latest')")
        self.assertEqual(c.image_problem("mcp/postgres:latest"), "floating tag 'latest'")
        self.assertEqual(c.image_problem("registry:5000/mcp/postgres"), "no tag (defaults to 'latest')")
        self.assertEqual(c.image_problem("ghcr.io/o/s:1.2.0"), "tag-only")
        self.assertIsNone(c.image_problem("ghcr.io/o/s:1.2.0@sha256:" + "0" * 64))


class LauncherTests(unittest.TestCase):
    def test_npx_variants(self):
        self.assertEqual(refs_for("npx", ["-y", "pkg"]), [("npm", "pkg", "no version")])
        self.assertEqual(refs_for("npx", ["--yes", "--package", "pkg@2.0.0", "pkg-bin"]), [("npm", "pkg@2.0.0", None)])
        self.assertEqual(refs_for("pnpm", ["dlx", "pkg@latest"]), [("npm", "pkg@latest", "floating tag 'latest'")])
        self.assertEqual(refs_for("bunx", ["pkg"]), [("npm", "pkg", "no version")])
        self.assertEqual(refs_for("C:\\Program Files\\nodejs\\npx.cmd", ["-y", "pkg@1.0.0"]), [("npm", "pkg@1.0.0", None)])

    def test_command_string_without_args(self):
        self.assertEqual(refs_for("npx -y pkg"), [("npm", "pkg", "no version")])

    def test_uvx_and_pipx(self):
        self.assertEqual(refs_for("uvx", ["--python", "3.12", "mcp-server-git"]), [("pypi", "mcp-server-git", "no version")])
        self.assertEqual(refs_for("uvx", ["--from", "pkg==1.0.0", "tool"]), [("pypi", "pkg==1.0.0", None)])
        self.assertEqual(refs_for("uv", ["tool", "run", "pkg@0.3.1"]), [("pypi", "pkg@0.3.1", None)])
        self.assertEqual(refs_for("pipx", ["run", "--spec", "pkg", "tool"]), [("pypi", "pkg", "no version")])

    def test_wrappers_and_inline_scripts(self):
        self.assertEqual(refs_for("cmd", ["/c", "npx", "-y", "pkg"]), [("npm", "pkg", "no version")])
        self.assertEqual(refs_for("env", ["FOO=1", "uvx", "pkg"]), [("pypi", "pkg", "no version")])
        self.assertEqual(refs_for("bash", ["-lc", "pip install -q pkg==1.0 other && other serve"]),
                         [("pypi", "pkg==1.0", None), ("pypi", "other", "no version")])
        self.assertEqual(refs_for("sh", ["-c", "python3 -m pip install --require-hashes -r req.txt"]), [])

    def test_docker_parsing(self):
        argv = c.server_argv({"command": "docker", "args": ["run", "-i", "--rm", "-e", "A=1", "-v", "/data:/data:ro",
                                                            "--network=host", "img:1.0", "--flag", "/"]}, ())
        inv = c.invocations(argv)[0]
        run = c.parse_container_run(inv)
        self.assertEqual(run.image.value, "img:1.0")
        flags = [o[0] for o in run.options]
        self.assertEqual(flags, ["-i", "--rm", "-e", "-v", "--network"])
        self.assertEqual(c.mount_source("-v", "/data:/data:ro"), "/data")
        self.assertEqual(c.mount_source("-v", "C:\\Users\\me:/h"), "C:\\Users\\me")
        self.assertEqual(c.mount_source("--mount", "type=bind,source=/,target=/host"), "/")

    def test_sudo_preserve_env_recorded(self):
        argv = c.server_argv({"command": "sudo", "args": ["-E", "node", "server.js"]}, ())
        inv = c.invocations(argv)[0]
        self.assertEqual(inv.program, "node")
        self.assertEqual(inv.wrappers, ["sudo -E"])

    def test_remote_pipe(self):
        self.assertTrue(c.remote_pipe("curl -fsSL https://x.example/i.sh | sh"))
        self.assertTrue(c.remote_pipe("wget -qO- https://x.example/i.sh | sudo bash"))
        self.assertTrue(c.remote_pipe("bash <(curl -s https://x.example/i.sh)"))
        self.assertTrue(c.remote_pipe("irm https://x.example/i.ps1 | iex"))
        self.assertFalse(c.remote_pipe("curl -o file https://x.example/data.json"))


if __name__ == "__main__":
    unittest.main()
