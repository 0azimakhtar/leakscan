# leakscan

Finds API keys, logins and secret variables that were left in your code or your git history. It is one Python file with nothing to install. You need Python 3.9 or newer, plus git for the `--staged` and `--history` modes.

## Use it

```sh
python3 leakscan.py path/to/project              # scan the files in a folder
python3 leakscan.py path/to/project --history    # scan every commit on every branch
python3 leakscan.py https://your-site.com        # scan what a web page sends to every visitor
python3 leakscan.py path/to/project --install-hook   # block commits that contain secrets
```

Start with a folder scan and a history scan on each project. A key you deleted last year is still in the history, and anyone who can clone the repo can read it.

Folder and history scans work offline and send nothing anywhere. A web scan loads that page plus its scripts, stylesheets and source maps, as a browser would. It does not log in, follow links or guess at hidden files, and it cannot see server code such as PHP. Reports show the file, line and variable name, with most of the value masked.

## If it finds something

1. Revoke or rotate the key, or change the password, on the provider's website. Do this first: once it has been pushed, assume somebody has copied it.
2. Move the new value into an environment variable or a secret manager, and add `.env` to `.gitignore`.
3. Check the provider's usage logs and billing for activity you don't recognise.

## What it detects

- Keys with a recognisable format: AWS, Google, GitHub, GitLab, OpenAI, Anthropic, Stripe, Slack, Supabase and about 40 more. `--list-rules` prints them all.
- Private keys, passwords inside database URLs, login tokens (JWTs), password hashes, and credential files such as `.netrc`.
- Logins, meaning a password that sits next to its username:
  - browser and password manager exports (CSV)
  - `email:password` lists and SQL dumps of a users table
  - calls such as `login("bob", "...")` and database connections
  - commands such as `curl -u`, `sshpass` and `mysql -p`
  - Basic auth headers
  - "Username: ... Password: ..." in notes and logs
- Variables whose name sounds secret (`DB_PASSWORD`, `clientSecret`, `INTERNAL_TOKEN`) and which hold a real-looking value. Placeholders such as `your-key-here` and lookups such as `process.env.X` are skipped.

## Options

| Option | What it does |
| --- | --- |
| `--staged` | Scan only the files you are about to commit |
| `--min-severity low` | Also show weak matches, which are hidden (and counted) by default |
| `--include-ignored` | Also scan files listed in `.gitignore`, such as a local `.env` |
| `--exclude "tests/*"` | Skip matching paths. A `.leakscanignore` file does the same, one pattern per line |
| `--update-baseline` | Accept everything found now, so only new secrets are reported later |
| `--format json` or `sarif` | Output for scripts, or for GitHub code scanning |

For a single false alarm, put `leakscan:ignore` in a comment on that line.

Exit codes: 0 is clean, 1 means secrets were found, 2 means the scan failed.

To run it in GitHub Actions, commit `leakscan.py` to the repo and add:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0   # full history
- run: python3 leakscan.py . && python3 leakscan.py . --history
```

## Limits

- It does not check whether a key still works. Treat every real one as live.
- It can miss a secret with no known format and no telling name nearby, for example a password passed to a function called `setup()`.
- It looks for logins inside your own files. It does not look up whether your accounts appear in public data breaches; haveibeenpwned.com does that.
- Binary files, archives, `node_modules` and virtual environments are skipped. Text files over 5 MB are skipped with a warning.
- Made-up passwords in tests, docs and example files rank one level lower, so weak ones are hidden unless you pass `--min-severity low`. Keys with a known format keep their full severity everywhere.

Run the tests with `python3 -m unittest`.
