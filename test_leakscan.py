"""Run with: python3 -m unittest

Every key here is made up at run time, so this file holds nothing that looks like a real one.
"""
import base64
import contextlib
import http.server
import io
import json
import os
import random
import string
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

import leakscan

RNG = random.Random(7)
ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"


def rnd(n, chars=ALNUM):
    """Random text that always has a digit and a letter."""
    return "a7" + "".join(RNG.choice(chars) for _ in range(n - 2))


SAMPLES = {
    "aws-access-key": lambda: "AKIA" + "".join(RNG.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)),
    "aws-secret-key": lambda: 'aws_secret_access_key = "' + rnd(40) + '"',
    "google-api-key": lambda: "AIza" + rnd(35),
    "google-oauth-secret": lambda: "GOCSPX-" + rnd(28),
    "azure-storage-key": lambda: "AccountName=x;AccountKey=" + rnd(86) + "==",
    "digitalocean-token": lambda: "dop_v1_" + rnd(64, HEX),
    "github-token": lambda: "ghp_" + rnd(36),
    "github-fine-grained-token": lambda: "github_pat_" + rnd(82),
    "gitlab-token": lambda: "glpat-" + rnd(20),
    "npm-token": lambda: "npm_" + rnd(36),
    "pypi-token": lambda: "pypi-AgE" + rnd(120),
    "rubygems-key": lambda: "rubygems_" + rnd(48, HEX),
    "dockerhub-token": lambda: "dckr_pat_" + rnd(27),
    "anthropic-key": lambda: "sk-ant-api03-" + rnd(95),
    "openai-key": lambda: "sk-proj-" + rnd(120),
    "openrouter-key": lambda: "sk-or-v1-" + rnd(64, HEX),
    "huggingface-token": lambda: "hf_" + "".join(RNG.choice(string.ascii_letters) for _ in range(34)),
    "groq-key": lambda: "gsk_" + rnd(52),
    "xai-key": lambda: "xai-" + rnd(80),
    "replicate-token": lambda: "r8_" + rnd(37),
    "perplexity-key": lambda: "pplx-" + rnd(48),
    "stripe-live-key": lambda: "sk_live_" + rnd(24),
    "stripe-test-key": lambda: "sk_test_" + rnd(24),
    "stripe-webhook-secret": lambda: "whsec_" + rnd(32),
    "shopify-token": lambda: "shpat_" + rnd(32, HEX),
    "square-token": lambda: "sq0csp-" + rnd(43),
    "slack-token": lambda: "xoxb-" + rnd(12, string.digits) + "-" + rnd(24),
    "slack-webhook": lambda: "https://hooks.slack.com/services/T" + rnd(8) + "/B" + rnd(8) + "/" + rnd(24),
    "discord-webhook": lambda: "https://discord.com/api/webhooks/" + "1" + "23987654" * 2 + "5/" + rnd(68),
    "discord-bot-token": lambda: "discord: M" + rnd(23) + "." + rnd(6) + "." + rnd(27),
    "telegram-bot-token": lambda: "987612543:AA" + rnd(33),
    "twilio-key": lambda: "SK" + rnd(32, HEX),
    "sendgrid-key": lambda: "SG." + rnd(22) + "." + rnd(43),
    "mailgun-key": lambda: "key-" + rnd(32, HEX),
    "mailchimp-key": lambda: rnd(32, HEX) + "-us12",
    "resend-key": lambda: "re_" + rnd(8) + "_" + rnd(24),
    "supabase-token": lambda: "sbp_" + rnd(40, HEX),
    "databricks-token": lambda: "dapi" + rnd(32, HEX),
    "airtable-token": lambda: "pat" + rnd(14) + "." + rnd(64, HEX),
    "notion-token": lambda: "ntn_" + rnd(46),
    "linear-key": lambda: "lin_api_" + rnd(40),
    "figma-token": lambda: "figd_" + rnd(40),
    "postman-key": lambda: "PMAK-" + rnd(24, HEX) + "-" + rnd(34, HEX),
    "sentry-token": lambda: "sntryu_" + rnd(64, HEX),
    "newrelic-key": lambda: "NRAK-A7" + rnd(27).upper()[2:],
    "grafana-token": lambda: "glsa_" + rnd(32) + "_" + rnd(8, HEX),
    "vault-token": lambda: "hvs." + rnd(90),
    "terraform-token": lambda: rnd(14) + ".atlasv1." + rnd(67),
    "doppler-token": lambda: "dp.pt." + rnd(43),
    "private-key": lambda: "-----BEGIN RSA " + "PRIVATE KEY-----\n" + rnd(64) + "\n" + rnd(64) + "\n-----END",
    "age-key": lambda: "AGE-SECRET-KEY-1A7" + rnd(58).upper()[2:],
    "jwt": lambda: "eyJ" + rnd(30) + ".eyJ" + rnd(60) + "." + rnd(43),
    "url-password": lambda: "postgres://app:" + rnd(12) + "@db.prod.internal:5432/main",
    "putty-key": lambda: "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nPrivate-Lines: 14\n" + rnd(64),
    "password-hash": lambda: "root:$6$" + rnd(16) + "$" + rnd(86) + ":0",
    "docker-login": lambda: '{"auths": {"r.io": {"auth": "' + base64.b64encode(b"bob:" + rnd(20).encode()).decode() + '"}}}',
    "netrc-password": lambda: "machine api.site.com login bob password hunter22",
    "pgpass-password": lambda: "db.site.com:5432:main:bob:hunter22",
    "rails-master-key": lambda: rnd(32, HEX),
    "bearer-token": lambda: "Authorization: Bearer " + rnd(40),
}

SAMPLE_PATHS = {"pgpass-password": "home/.pgpass", "rails-master-key": "config/master.key"}


def found(text, path="app.py", floor="medium"):
    limit = leakscan.SEVERITIES.index(floor)
    return [f for f in leakscan.scan_text(text, path) if leakscan.SEVERITIES.index(f.severity) >= limit]


def cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = leakscan.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class ProviderRules(unittest.TestCase):
    def test_every_rule_has_a_sample(self):
        self.assertEqual({r.id for r in leakscan.RULES}, set(SAMPLES))

    def test_each_rule_finds_its_sample(self):
        for rule, make in SAMPLES.items():
            path = SAMPLE_PATHS.get(rule, "app.py")
            for template in ("{}\n",) if rule in SAMPLE_PATHS else ("{}\n", "call('{}')\n", "a = 1\n{} # note\n"):
                with self.subTest(rule=rule, template=template):
                    self.assertIn(rule, [f.rule for f in found(template.replace("{}", make()), path)])

    def test_key_after_escaped_newline(self):
        self.assertEqual([f.rule for f in found('"x\\n' + SAMPLES["github-token"]() + '"')], ["github-token"])

    def test_private_key_inside_json(self):
        text = '{"private_key": "-----BEGIN ' + "PRIVATE KEY-----\\n" + rnd(64) + "\\n" + rnd(64) + '\\n"}'
        self.assertEqual([f.rule for f in found(text, "sa.json")], ["private-key"])

    def test_placeholders_are_skipped(self):
        for text in ("AKIAIOSFODNN7" + "EXAMPLE", "sk_live_" + "x" * 24, "ghp_" + "a" * 36,
                     "postgres://user:${DB_PASS}@db.host.com/x", "postgres://user:<password>@db.host.com/x",
                     "Authorization: Bearer YOUR_ACCESS_TOKEN_GOES_HERE1"):
            with self.subTest(text=text):
                self.assertEqual(found(text), [])

    def test_supabase_roles(self):
        def token(role):
            body = base64.urlsafe_b64encode(json.dumps({"iss": "supabase", "role": role}).encode()).decode().rstrip("=")
            return "eyJ" + rnd(30) + "." + body + "." + rnd(43)
        self.assertEqual(found(token("service_role"))[0].severity, "critical")
        self.assertEqual(found(token("anon"), floor="low")[0].severity, "low")


class SecretVariables(unittest.TestCase):
    def test_found(self):
        r = rnd(32)
        cases = [
            (f'API_KEY = "{r}"', "a.py"), (f"const apiKey: string = '{r}'", "a.ts"), (f'{{"client_secret": "{r}"}}', "a.json"),
            (f"INTERNAL_TOKEN={r}", ".env"), (f"export INTERNAL_TOKEN={r}  # prod", "run.sh"), (f"my_token: {r}", "notes.md"),
            ('password = "Tr0ub4dor!"', "a.py"), ("DB_PASSWORD=p@ss(w0rd#1", ".env.production"), ("db_pass: hunter22", "c.yml"),
            ('JWT_SECRET = "supersecretjwtkey"', "a.py"), ('SMTP_PASSWORD="abcd efgh ijkl mnop"', "a.env"),
            ('os.getenv("SECRET_KEY", "tacos4ever")', "a.py"), ('process.env.JWT_SECRET || "tacos4ever"', "a.js"),
            ("- name: DB_PASSWORD\n  value: hunter22", "k8s.yaml"), ("<password>hunter22</password>", "settings.xml"),
            ('<add key="ApiKey" value="' + r + '" />', "web.config"), ('"api_key = \\"' + r + '\\"\\n"', "n.ipynb"),
            ('connectionString = "Server=db;User=sa;Password=hunter22;"', "a.cs"),
            (f"//registry.npmjs.org/:_authToken={r}", ".npmrc"), ("ENV DB_PASSWORD=hunter22", "Dockerfile"),
            ("define( 'DB_PASSWORD', 'hunter22' );", "wp-config.php"), ("auth: { user: 'bob', pass: 'hunter22' }", "mail.js"),
            ('<Pass encoding="base64">aHVudGVyMjI=</Pass>', "filezilla.xml"),
            ("define('AUTH_SALT', 'j@cGIZJfObpPU);AZgYH5,ubbSlUp|ZnLZNlq|;tkFe5xc(=_0[LKbF71T.EE ~9');", "wp-config.php"),
        ]
        for text, path in cases:
            with self.subTest(text=text):
                self.assertEqual([f.rule for f in found(text, path)], ["secret-variable"])

    def test_not_secrets(self):
        cases = [
            ('password = os.environ["DB_PASSWORD"]', "a.py"), ("password: ${DB_PASSWORD}", "a.yml"), ("API_KEY=$OTHER_KEY", "a.sh"),
            ('API_KEY = "your-api-key-here"', "a.py"), ('password = "changeme"', "a.py"), ("SECRET=", ".env"),
            ('"forgot_password": "auth.forgot_password"', "en.json"), ('<input type="password" name="password">', "a.html"),
            ('passwordLabel = "Password123"', "a.js"), ('TOKEN_URL = "https://auth.site.com/oauth2/v1/token"', "a.py"),
            ('secretName: "my-app-tls-2024"', "k.yaml"), ("secrets: inherit", "ci.yml"), ("token: ${{ secrets.GITHUB_TOKEN }}", "ci.yml"),
            ('"tokenizer": "bert-base-uncased-v2-large"', "a.json"), ("credentials: 'same-origin'", "a.js"),
            ('password = var.db_password', "a.tf"), ("password: string", "a.yaml"), ('if password == "Tr0ub4dor!":', "a.py"),
            ('password_file = "/run/secrets/db_password"', "a.py"), ('"password": "Contraseña"', "es.json"),
            ('error = "Enter your password: must be 8 characters"', "a.py"), ("max_tokens = 4096000", "a.yml"),
            ('"@inquirer/password": "^5.3.0"', "package.json"), ('t="New password: "),E=n.limit;(t="x")', "min.js"),
            ('"api_key_warning": "このAPIキーは完全に削除されます。このキーを使用しているアプリは2分後にアクセスできなくなりますのでご注意ください"', "ja.json"),
            ("reset_password: 6cb079319334bba4cf58623e2f8c944d", "i18n.lock"),
            ("user.password = hasher.encode_md5_hash(md5_hash, salt)", "notes.txt"), ('pass  # "secret" = nothing', "a.py"),
        ]
        for text, path in cases:
            with self.subTest(text=text):
                self.assertEqual(found(text, path), [])

    def test_fakes_in_tests_and_docs_rank_lower(self):
        weak, strong = 'password = "Tr0ub4dor!"', f'API_KEY = "{rnd(32)}"'
        for path in ("tests/a.py", "src/a.test.ts", "docs/setup.txt", "README.md", ".env.example"):
            with self.subTest(path=path):
                self.assertEqual(found(weak, path), [])
                self.assertEqual(found(strong, path)[0].severity, "medium")
        self.assertEqual(found(SAMPLES["github-token"](), "tests/a.py")[0].severity, "critical")

    def test_browser_prefix_is_noted(self):
        self.assertIn("browser", found(f"NEXT_PUBLIC_API_SECRET={rnd(32)}", ".env")[0].note)

    def test_ignore_comment(self):
        self.assertEqual(found(f'API_KEY = "{rnd(32)}"  # leakscan:ignore'), [])

    def test_position(self):
        f = found(f'a\nb\nKEY = "{SAMPLES["github-token"]()}"')[0]
        self.assertEqual((f.line, f.col), (3, 8))

    def test_big_awkward_lines_stay_fast(self):
        for text in ("a" * 1_000_000, "password" * 125_000, "key-" * 250_000, "https://a:" * 100_000, "eyJ" * 300_000,
                     "a.b-" * 250_000, '"token":' * 125_000, "= " * 500_000 + "secret", "-----BEGIN PRIVATE KEY-----" * 37_000,
                     "bearer " * 140_000, "aws secret " * 90_000, "password=" + " " * 1_000_000,
                     "curl -u " * 125_000, "user:pass" * 110_000, "a@b.c:" * 170_000, "user: a\n" * 125_000, "login('" * 140_000,
                     "mysql -u a " * 90_000, "INSERT INTO t (user,password) VALUES " + "('a','" * 160_000,
                     "username,password\n" + "a,b\n" * 250_000, "username,password\n" + "a,hunter22\n" * 90_000):
            with self.subTest(text=text[:20]):
                t = time.time()
                leakscan.scan_text(text, "x.env")
                leakscan.scan_text(text, "x.txt")
                self.assertLess(time.time() - t, 10)


class Logins(unittest.TestCase):
    def test_found(self):
        basic = base64.b64encode(b"bob:hunter22").decode()
        cases = [
            ('conn.login("bob", "hunter22")', "a.py", "login-in-code"), ("requests.get(u, auth=('bob', 'hunter22'))", "a.py", "login-in-code"),
            ('signInWithEmailAndPassword("bob@site.com", "hunter22")', "a.js", "login-in-code"),
            ('new mysqli("localhost", "bob", "hunter22")', "a.php", "login-in-code"),
            ('DriverManager.getConnection(url, "bob", "hunter22")', "A.java", "login-in-code"),
            ("curl -s -u bob:hunter22 https://api.site.com", "a.sh", "login-in-command"),
            ("sshpass -p 'hunter22' ssh bob@host", "a.sh", "login-in-command"),
            ("mysqldump -h db -u bob -phunter22 main", "a.sh", "login-in-command"),
            ("docker login -u bob -p hunter22 r.io", "ci.yml", "login-in-command"),
            ("CREATE USER 'bob'@'%' IDENTIFIED BY 'hunter22';", "a.sql", "login-in-sql"),
            ("ALTER ROLE bob WITH LOGIN PASSWORD 'hunter22';", "a.sql", "login-in-sql"),
            (f'headers = {{"Authorization": "Basic {basic}"}}', "a.py", "basic-auth"),
            ("Staging\nUsername: bob\nPassword: hunter22\n", "notes.txt", "login-in-text"),
            ("URL: https://site.com\nUSER: bob@site.com\nPASS: hunter22\n", "log.txt", "login-in-text"),
            ("user: bob / pass: hunter22", "notes", "login-in-text"),
            ("bob@site.com:hunter22\namy@site.com:tacos4ever\n", "dump.txt", "login-list"),
            ("https://site.com/login:bob@site.com:hunter22\n", "dump.txt", "login-list"),
            ("name,url,username,password\nSite,https://site.com,bob,hunter22\n", "Chrome Passwords.csv", "login-list"),
            ('"url","username","password"\r\n"https://site.com","bob","a,b""c1"\r\n', "logins.csv", None),
            ("INSERT INTO `users` (`id`, `email`, `password`) VALUES\n(1, 'bob@site.com', 'hunter22'),\n(2, 'x@site.com', 'it''s4me');",
             "dump.sql", "login-list"),
        ]
        for text, path, rule in cases:
            with self.subTest(text=text):
                got = found(text, path)
                if rule:
                    self.assertEqual([f.rule for f in got], [rule])
                    self.assertNotIn("hunter22", repr(got))

    def test_not_logins(self):
        cases = [
            ('login("bob", password)', "a.py"), ('login("username", "password")', "a.py"), ('curl -u "$USER:$PASS" https://x.com', "a.sh"),
            ("curl -u user:<password> https://x.com", "a.sh"), ('passport.authenticate("local", {})', "a.js"),
            ('auth("GET", "/v1/users2")', "a.py"), ("git@github.com:org/repo2.git", "a.txt"), ("bob@host.com:8080", "a.txt"),
            ("bob@host.com:~/dir1/file", "a.txt"), ("Contact bob@site.com: he knows", "a.txt"),
            ("Username: bob\nPassword: ask Amy", "a.txt"), ("Basic understanding of things", "a.txt"),
            ("Username: your name\nPassword: ********", "a.txt"), ("docker login -u bob --password-stdin", "a.sh"),
            ("name,password_policy\nbob,strict2\n", "a.csv"), ("mysql -u root -p main", "a.sh"),
            ("INSERT INTO t (username, password) VALUES (?, ?)", "a.py"),
        ]
        for text, path in cases:
            with self.subTest(text=text):
                self.assertEqual(found(text, path), [])

    def test_list_is_one_finding_with_a_count(self):
        (f,) = found("".join(f"u{i}@site.com:hunter{i}x\n" for i in range(500)), "dump.txt")
        self.assertEqual(f.severity, "critical")
        self.assertIn("500 logins", f.note)
        self.assertEqual((f.line, f.variable), (1, "for u***@site.com"))

    def test_fakes_in_tests_are_hidden_but_lists_are_not(self):
        self.assertEqual(found('client.login("bob", "hunter22")', "tests/a.py"), [])
        self.assertTrue(found("bob@site.com:hunter22\n", "tests/a.txt"))


class WebPages(unittest.TestCase):
    def serve(self, pages, cookie=None):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = pages.get(self.path)
                self.send_response(200 if body is not None else 404)
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()
                self.wfile.write((body or "").encode())

            def log_message(self, *args):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def scan(self, url):
        code, out, err = cli(url, "--format", "json")
        return code, json.loads(out)["findings"] if out else [], err

    def test_page_scripts_and_source_maps(self):
        url = self.serve({
            "/": '<script src="/app.js?v=1"></script><script src="gone.js"></script><script src="file:///etc/passwd"></script>',
            "/app.js?v=1": f"x='{SAMPLES['stripe-live-key']()}'\n//# sourceMappingURL=app.js.map",
            "/app.js.map": json.dumps({"sources": ["src/db.ts"], "sourcesContent": ['login("bob", "hunter22")']}),
        })
        code, findings, err = self.scan(url + "/")
        self.assertEqual(code, 1)
        self.assertEqual({(f["rule"], f["path"]) for f in findings}, {
            ("stripe-live-key", url + "/app.js?v=1"), ("login-in-code", url + "/app.js.map > src/db.ts")})
        self.assertIn("gone.js", err)
        self.assertNotIn("passwd", err)

    def test_session_id_printed_in_page(self):
        sid = rnd(32, HEX)
        url = self.serve({"/": f"<html>\n<!--Session ID: {sid}-->"}, f"PHPSESSID={sid}; path=/")
        _, (f,), _ = self.scan(url + "/")
        self.assertEqual((f["rule"], f["line"]), ("session-in-page", 2))
        self.assertNotIn(sid, json.dumps(f))

    def test_unreachable_page_fails_loudly(self):
        self.assertEqual(self.scan(self.serve({}) + "/")[0], 2)


class CommandLine(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.key = SAMPLES["stripe-live-key"]()

    def git(self, *args, ok=True):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        r = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=self.dir, env=env,
                           capture_output=True, text=True)
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def write(self, name, text):
        p = self.dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text if isinstance(text, bytes) else text.encode())

    def commit(self, msg="c"):
        self.git("add", "-A")
        self.git("commit", "-qm", msg)

    def test_clean_folder(self):
        self.write("a.py", "print('hi')\n")
        self.assertEqual(cli(self.dir)[0], 0)

    def test_value_is_never_printed(self):
        password = "Tr0ub4dor!"
        self.write("a.py", f'k = "{self.key}"\npassword = "{password}"\n')
        for fmt in ("text", "json", "sarif"):
            code, out, err = cli(self.dir, "--format", fmt)
            self.assertEqual(code, 1)
            self.assertIn("a.py", out)
            for secret in (self.key, password):
                self.assertNotIn(secret, out + err)
            if fmt != "text":
                json.loads(out)

    def test_missing_path_and_non_repo_fail_loudly(self):
        self.assertEqual(cli(self.dir / "nope")[0], 2)
        self.assertEqual(cli(self.dir, "--history")[0], 2)

    def test_utf16_binary_and_large_files(self):
        self.write("win.env", f"API_KEY={self.key}\n".encode("utf-16"))
        self.write("a.bin", b"\0\1" + self.key.encode())
        self.write("big.txt", "a" * 2_000_000)
        code, out, err = cli(self.dir, "--max-size", "1", "--format", "json")
        self.assertEqual([f["path"] for f in json.loads(out)["findings"]], ["win.env"])
        self.assertIn("big.txt", err)

    def test_gitignored_files(self):
        self.git("init", "-q")
        self.write(".gitignore", ".env\nbuild/\n")
        self.write(".env", f"K={self.key}\n")
        self.write("build/x.js", f"K='{self.key}'\n")
        self.assertEqual(cli(self.dir)[0], 0)
        self.assertEqual(cli(self.dir, "--include-ignored")[0], 1)
        self.assertEqual(cli(self.dir / ".env")[0], 1)
        self.assertEqual(cli(self.dir / "build")[0], 1)

    def test_excludes(self):
        self.write("tests/data/a.py", f'k = "{self.key}"')
        self.assertEqual(cli(self.dir)[0], 1)
        self.assertEqual(cli(self.dir, "--exclude", "tests/")[0], 0)
        self.write(".leakscanignore", "# fixtures\ntests/*.py\n")
        self.assertEqual(cli(self.dir)[0], 0)

    def test_baseline_accepts_old_but_not_new(self):
        self.write("a.py", f'k = "{self.key}"\n')
        cli(self.dir, "--update-baseline")
        self.assertNotIn(self.key, (self.dir / leakscan.BASELINE_FILE).read_text())
        self.assertEqual(cli(self.dir)[0], 0)
        self.write("a.py", f'\n\nk = "{self.key}"\n')  # moved
        self.assertEqual(cli(self.dir)[0], 0)
        self.write("a.py", f'k = "{SAMPLES["stripe-live-key"]()}"\n')
        self.assertEqual(cli(self.dir)[0], 1)

    def test_staged_reads_the_index(self):
        self.git("init", "-q")
        self.write("sub/a b.py", f'k = "{self.key}"\n')
        self.git("add", "-A")
        self.write("sub/a b.py", "clean\n")
        self.assertEqual(cli(self.dir / "sub", "--staged")[0], 1)
        self.git("add", "-A")
        self.assertEqual(cli(self.dir, "--staged")[0], 0)

    def test_hook_blocks_commit(self):
        self.git("init", "-q")
        self.assertEqual(cli(self.dir, "--install-hook")[0], 0)
        self.assertEqual(cli(self.dir, "--install-hook")[0], 2)  # never overwrites
        self.write("a.py", f'k = "{self.key}"\n')
        self.git("add", "-A")
        self.assertNotEqual(self.git("commit", "-m", "x", ok=False).returncode, 0)
        self.write("a.py", "clean\n")
        self.commit()

    def history(self):
        return json.loads(cli(self.dir, "--history", "--format", "json")[1])["findings"]

    def test_history_finds_deleted_secret(self):
        self.git("init", "-q")
        self.write("dir/é a.py", f'one\ntwo\nk = "{self.key}"\n')
        self.commit("first")
        first = self.git("rev-parse", "HEAD").stdout.strip()
        self.write("dir/é a.py", "one\ntwo\n")
        self.commit("remove")
        self.assertEqual(cli(self.dir)[0], 0)
        (f,) = self.history()
        self.assertEqual((f["path"], f["line"], f["commit"]), ("dir/é a.py", 3, first))

    def test_history_with_lines_that_look_like_diff_headers(self):
        self.git("init", "-q")
        self.write("a.txt", "-- old\nkeep\n")
        self.commit("one\n\ndiff --git a/x b/x")
        self.write("a.txt", f"++ b/fake\n@@ -1 +1 @@\nkeep\nk '{self.key}'")
        self.commit("two")
        (f,) = self.history()
        self.assertEqual((f["path"], f["line"]), ("a.txt", 4))

    def test_history_covers_merges_messages_and_other_branches(self):
        self.git("init", "-q", "-b", "main")
        self.write("a.txt", "1\n")
        self.commit()
        self.git("checkout", "-qb", "side")
        self.write("a.txt", "side\n")
        self.commit("oops " + SAMPLES["github-token"]())
        self.git("checkout", "-q", "main")
        self.write("a.txt", "main\n")
        self.commit()
        self.git("merge", "side", ok=False)
        self.write("a.txt", f"main\nside\nk '{self.key}'\n")  # typed while resolving the conflict
        self.commit("merge")
        self.git("checkout", "-qb", "other")
        self.write("b.txt", SAMPLES["npm-token"]())
        self.commit()
        self.git("checkout", "-q", "main")
        got = {(f["rule"], f["path"], f["line"]) for f in self.history()}
        self.assertEqual(got, {("github-token", "(commit message)", 1), ("stripe-live-key", "a.txt", 3),
                               ("npm-token", "b.txt", 1)})

    def test_own_source_is_clean(self):
        for name in ("leakscan.py", "README.md"):
            self.assertEqual(cli(Path(__file__).parent / name)[0], 0, name)


if __name__ == "__main__":
    unittest.main()
