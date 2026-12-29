#!/usr/bin/env python3
"""leakscan: find leaked API keys, logins and hardcoded secret variables.

    leakscan.py [PATH]              scan the files in a folder (default: .)
    leakscan.py https://site.com    scan what a web page sends to every visitor
    leakscan.py --staged            scan what you are about to commit
    leakscan.py --history           scan every commit on every branch
    leakscan.py --install-hook      run --staged automatically before each commit

Works offline (except when given a web address), needs only Python 3.9+ (and git for the git modes). Secret values
are never printed in full. Exit code: 0 clean, 1 secrets found, 2 scan failed.
"""
from __future__ import annotations

import argparse
import base64
import bisect
import csv
import fnmatch
import hashlib
import io
import json
import math
import os
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

VERSION = "1.0.0"
SEVERITIES = ["low", "medium", "high", "critical"]
IGNORE_MARK = "leakscan:ignore"
IGNORE_FILE = ".leakscanignore"
BASELINE_FILE = ".leakscan-baseline.json"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
             ".tox", ".mypy_cache", ".pytest_cache", ".gradle", ".terraform"}


IS_URL = re.compile(r"https?://", re.I)


class ScanError(Exception):
    """The scan could not be completed, so its result can't be trusted."""


# --------------------------------------------------------------------------
# Provider rules: credentials recognisable by their own format.
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    id: str
    desc: str
    severity: str
    regex: re.Pattern
    keywords: tuple  # at least one must be present before the regex runs; lowercase ones ignore case
    path: str = ""   # only applies to files whose path matches this regex


# A token starts where no letter/digit precedes it, or right after a literal \n, \r
# or \t escape (JSON files and notebooks store newlines that way).
_START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))"
_END = r"(?![A-Za-z0-9])"


def _token(id, desc, severity, body, *keywords, flags=0):
    return Rule(id, desc, severity, re.compile(f"{_START}(?P<v>{body}){_END}", flags), keywords)


def _raw(id, desc, severity, pattern, *keywords, flags=0, path=""):
    return Rule(id, desc, severity, re.compile(pattern, flags), keywords, path)


RULES = [
    # Cloud
    _token("aws-access-key", "AWS access key ID", "critical", r"(?:AKIA|ASIA)[A-Z2-7]{16}", "akia", "asia"),
    _raw("aws-secret-key", "AWS secret access key", "critical",
         r"aws.{0,20}(?:secret|sk).{0,25}?[=:]\s{0,5}\\?[\"']?(?P<v>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
         "aws", flags=re.I),
    _token("google-api-key", "Google API key", "high", r"AIza[\w-]{35}", "aiza"),
    _token("google-oauth-secret", "Google OAuth client secret", "critical", r"GOCSPX-[\w-]{28}", "gocspx-"),
    _raw("azure-storage-key", "Azure storage account key", "critical",
         r"AccountKey=(?P<v>[A-Za-z0-9+/]{86}==)", "accountkey="),
    _token("digitalocean-token", "DigitalOcean token", "critical", r"do[opr]_v1_[0-9a-f]{64}",
           "dop_v1_", "doo_v1_", "dor_v1_"),
    # Code hosting and packages
    _token("github-token", "GitHub token", "critical",
           r"gh[pousr]_[A-Za-z0-9][\w.-]{34,600}[A-Za-z0-9]", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    _token("github-fine-grained-token", "GitHub fine-grained token", "critical",
           r"github_pat_\w{82}", "github_pat_"),
    _token("gitlab-token", "GitLab token", "critical",
           r"gl(?:pat|dt|rt|ptt|ft|soat|cbt|agent)-[\w.-]{19,300}\w", "glpat-", "gldt-", "glrt-", "glptt-",
           "glft-", "glsoat-", "glcbt-", "glagent-"),
    _token("npm-token", "npm access token", "critical", r"npm_[A-Za-z0-9]{36}", "npm_"),
    _token("pypi-token", "PyPI upload token", "critical", r"pypi-AgE[\w-]{50,1000}", "pypi-age"),
    _token("rubygems-key", "RubyGems API key", "critical", r"rubygems_[0-9a-f]{48}", "rubygems_"),
    _token("dockerhub-token", "Docker Hub token", "critical", r"dckr_[po]at_[\w-]{27,60}", "dckr_"),
    # AI
    _token("anthropic-key", "Anthropic API key", "critical", r"sk-ant-[a-z0-9]{2,12}-[\w-]{20,300}", "sk-ant-"),
    _token("openai-key", "OpenAI API key", "critical",
           r"sk-(?:(?:proj|svcacct|admin|None)-[\w-]{20,300}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})",
           "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-none-", "t3blbkfj"),
    _token("openrouter-key", "OpenRouter API key", "critical", r"sk-or-v1-[0-9a-f]{64}", "sk-or-v1-"),
    _token("huggingface-token", "Hugging Face token", "critical", r"hf_[A-Za-z]{34}", "hf_"),
    _token("groq-key", "Groq API key", "critical", r"gsk_[A-Za-z0-9]{52}", "gsk_"),
    _token("xai-key", "xAI API key", "critical", r"xai-[A-Za-z0-9]{80}", "xai-"),
    _token("replicate-token", "Replicate API token", "critical", r"r8_[A-Za-z0-9]{37}", "r8_"),
    _token("perplexity-key", "Perplexity API key", "critical", r"pplx-[A-Za-z0-9]{48}", "pplx-"),
    # Payments and commerce
    _token("stripe-live-key", "Stripe live key", "critical", r"[sr]k_live_[A-Za-z0-9]{16,250}",
           "sk_live_", "rk_live_"),
    _token("stripe-test-key", "Stripe test key", "medium", r"[sr]k_test_[A-Za-z0-9]{16,250}",
           "sk_test_", "rk_test_"),
    _token("stripe-webhook-secret", "Stripe webhook secret", "high", r"whsec_[A-Za-z0-9+/]{24,100}", "whsec_"),
    _token("shopify-token", "Shopify token", "critical", r"shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}",
           "shpat_", "shpca_", "shppa_", "shpss_"),
    _token("square-token", "Square access token", "critical", r"(?:EAAA[\w-]{60}|sq0csp-[\w-]{43})",
           "eaaa", "sq0csp-"),
    # Messaging and email
    _token("slack-token", "Slack token", "critical",
           r"(?:xox[abeoprs]-[A-Za-z0-9-]{10,250}|xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]{20,100})", "xox", "xapp-"),
    _raw("slack-webhook", "Slack webhook URL", "high",
         r"(?P<v>https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{30,120})",
         "hooks.slack.com"),
    _raw("discord-webhook", "Discord webhook URL", "high",
         r"(?P<v>https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{60,80})", "/api/webhooks/"),
    _token("discord-bot-token", "Discord bot token", "critical",
           r"[MNO][A-Za-z\d]{23,27}\.[\w-]{6}\.[\w-]{27,40}", "discord", "bot_token", "bottoken"),
    _token("telegram-bot-token", "Telegram bot token", "critical", r"\d{8,10}:AA[\w-]{33}", ":aa"),
    _token("twilio-key", "Twilio API key SID", "high", r"SK[0-9a-f]{32}", "SK"),
    _token("sendgrid-key", "SendGrid API key", "critical", r"SG\.[\w-]{22}\.[\w-]{43}", "sg."),
    _token("mailgun-key", "Mailgun API key", "critical", r"key-[0-9a-f]{32}", "key-"),
    _token("mailchimp-key", "Mailchimp API key", "critical", r"[0-9a-f]{32}-us\d{1,2}", "-us"),
    _token("resend-key", "Resend API key", "critical", r"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}", "re_"),
    # Data, infrastructure, SaaS
    _token("supabase-token", "Supabase secret", "critical", r"(?:sbp_[0-9a-f]{40}|sb_secret_[\w-]{20,60})",
           "sbp_", "sb_secret_"),
    _token("databricks-token", "Databricks token", "critical", r"dapi[0-9a-f]{32}(?:-\d)?", "dapi"),
    _token("airtable-token", "Airtable token", "critical", r"pat[A-Za-z0-9]{14}\.[0-9a-f]{64}", "pat"),
    _token("notion-token", "Notion token", "critical", r"(?:ntn_[A-Za-z0-9]{40,60}|secret_[A-Za-z0-9]{43})",
           "ntn_", "secret_"),
    _token("linear-key", "Linear API key", "critical", r"lin_(?:api|oauth)_[A-Za-z0-9]{40,64}", "lin_"),
    _token("figma-token", "Figma token", "critical", r"fig[dour]_[\w-]{40,60}", "figd_", "figo_", "figu_", "figr_"),
    _token("postman-key", "Postman API key", "critical", r"PMAK-[0-9a-f]{24}-[0-9a-f]{34}", "pmak-"),
    _token("sentry-token", "Sentry token", "high", r"sntry[su]_[\w+/=-]{40,500}", "sntrys_", "sntryu_"),
    _token("newrelic-key", "New Relic user key", "high", r"NRAK-[A-Z0-9]{27}", "nrak-"),
    _token("grafana-token", "Grafana token", "critical",
           r"(?:glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}|glc_[A-Za-z0-9+/]{32,400})", "glsa_", "glc_"),
    _token("vault-token", "HashiCorp Vault token", "critical", r"hv[sbr]\.[\w-]{24,300}", "hvs.", "hvb.", "hvr."),
    _token("terraform-token", "Terraform Cloud token", "critical",
           r"[A-Za-z0-9]{14}\.atlasv1\.[\w-]{60,70}", ".atlasv1."),
    _token("doppler-token", "Doppler token", "critical",
           r"dp\.(?:pt|st|ct|sa|scim|audit)\.[\w.-]{40,100}", "dp."),
    # Formats shared by many services
    _raw("private-key", "Private key", "critical",
         r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:(?!-----)[\s\S]){0,200}?(?P<v>[A-Za-z0-9+/=]{40,})",
         "private key"),
    _raw("putty-key", "PuTTY private key", "critical",
         r"PuTTY-User-Key-File-\d[\s\S]{0,8000}?Private-Lines: \d+\s+(?P<v>[A-Za-z0-9+/=]{40,})", "putty-user-key-file"),
    _token("age-key", "age private key", "critical", r"AGE-SECRET-KEY-1[A-Z0-9]{58}", "age-secret-key-1"),
    _token("jwt", "JSON Web Token", "medium", r"eyJ[\w-]{10,3000}\.eyJ[\w-]{10,6000}\.[\w-]{20,1000}", "eyj"),
    _raw("url-password", "Password inside a URL", "critical",
         r"(?<=[A-Za-z0-9])://[^\s:/@\"'<>`]{0,100}:"
         r"(?P<v>[^\s/@\"'<>`]{3,300})@(?P<host>[^\s/\"'<>:,?`\\)]+)", "://"),
    _raw("bearer-token", "Hardcoded bearer token", "high",
         r"\bbearer\s{1,3}(?P<v>[\w.~+/-]{20,2000}={0,2})", "bearer", flags=re.I),
    _raw("password-hash", "Password hash", "medium",
         r"(?P<v>\$(?:1|5|6|y|2[abxy]|apr1)\$[\w./$=,]{20,200})", "$"),
    # Credential files
    _raw("docker-login", "Docker registry login", "critical",
         r"\"auth\"\s{0,5}:\s{0,5}\"(?P<v>[A-Za-z0-9+/]{12,4000}={0,2})\"", '"auth"'),
    _raw("netrc-password", ".netrc password", "critical",
         r"\bmachine\s{1,5}\S{1,200}\s{1,5}login\s{1,5}\S{1,200}\s{1,5}password\s{1,5}(?P<v>\S{3,300})", "machine"),
    _raw("pgpass-password", ".pgpass password", "critical",
         r"^[^:#\s]+:(?:\d+|\*):[^:\s]+:[^:\s]+:(?P<v>\S{3,300})$", ":", flags=re.M, path=r"pgpass"),
    _raw("rails-master-key", "Rails master key", "critical",
         r"^(?P<v>[0-9a-f]{32})\s*$", "", path=r"(^|/)(master|credentials/\w+)\.key$"),
]


# --------------------------------------------------------------------------
# Secret variables: NAME = value, where the name sounds secret.
# --------------------------------------------------------------------------

_SECRETISH = (r"(?:passw(?:or)?d|passphrase|pwd|secret|token|credential|api[_-]?key|"
              r"(?:access|private|encryption|signing|auth|master|service|account)[_-]?key|"
              r"conn(?:ection)?[_-]?str(?:ing)?|[_-](?:key|salt|pw)(?![a-z])|(?<![a-z])pass(?![a-z]))")
_NAME = r"(?P<name>[\w.\-]{0,50}?" + _SECRETISH + r"[\w.\-]{0,40})"
_NAME_START = r"(?<![\w.\-])"
_QUOTED = r"\\?(?P<q>[\"'`])(?P<v>(?:(?!\\?(?P=q))[^\r\n]){6,500})\\?(?P=q)"
_BARE = r"(?P<v>[^\s\"'`]{6,500})(?=\s|$)"
_SEP = r"(?::[ \t]?[\w\[\]|?. ]{1,40}=|:=|=>|\|\||\?\?|=|:)"

SECRET_WORD = re.compile(_SECRETISH)  # run on lowercased text, which is much faster than re.I
QUOTED_VAR = re.compile(_NAME_START + _NAME + r"\\?[\"'\]]{0,2}[ \t]{0,20}" + _SEP + r"\s{0,20}[bruf]{0,2}" + _QUOTED, re.I)
BARE_VAR = re.compile(_NAME_START + _NAME + r"[\"']?[ \t]{0,20}[=:][ \t]{0,20}" + _BARE, re.I | re.M)
# getenv("SECRET", "fallback") and PHP's define("DB_PASSWORD", "...")
ENV_DEFAULT = re.compile(r"(?:env|environ\.get|setdefault|config|define)\(\s{0,20}[\"']" + _NAME + r"[\"']\s{0,20},\s{0,20}"
                         r"(?:\w+\s{0,3}=\s{0,3})?" + _QUOTED, re.I)
# Kubernetes / Compose / Render:  - name: DB_PASSWORD \n value: hunter2
YAML_PAIR = re.compile(r"\b(?:name|key):[ \t]{1,5}[\"']?" + _NAME + r"[\"']?[ \t]*\r?\n[ \t]*value:[ \t]{1,5}"
                       r"(?:(?P<q>[\"'])(?P<v>[^\"'\r\n]{6,500})(?P=q)|(?P<v2>[^\s\"']{6,500}))", re.I)
XML_TAG = re.compile(r"<" + _NAME + r"(?: [^<>]{0,100})?>(?P<v>[^<>\s]{6,500})</", re.I)
XML_ATTR = re.compile(r"\b(?:key|name)=\"" + _NAME + r"\"\s{1,5}(?:connectionString|value)=\"(?P<v>[^\"\r\n]{6,500})\"", re.I)
QUOTED_PATTERNS = [QUOTED_VAR, ENV_DEFAULT, YAML_PAIR, XML_TAG, XML_ATTR]

CONFIG_EXT = {".env", ".ini", ".cfg", ".conf", ".cnf", ".config", ".properties", ".props", ".yml", ".yaml", ".toml",
              ".sh", ".bash", ".zsh", ".fish", ".envrc", ".npmrc", ".pypirc", ".service", ".ps1", ".bat", ".cmd"}
CODE_EXT = {".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".kts", ".scala", ".go", ".rb",
            ".php", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rs", ".swift", ".m", ".dart", ".vue", ".svelte", ".html",
            ".htm", ".css", ".scss", ".less", ".sql", ".tf", ".tfvars", ".hcl", ".gradle", ".groovy", ".lua", ".pl",
            ".ex", ".exs", ".erl", ".clj", ".r", ".jl", ".json", ".ipynb", ".map", ".svg", ".xml", ".proto", ".graphql"}

PUBLIC_PREFIX = re.compile(r"^(?:.*\.)?(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_")
WEAK_OK = re.compile(r"passw|pwd|passphrase|[_-]pass$|[_-]pw$|^pass|secret", re.I)
# "password_reset_url", "tokenType", "secretName" describe a secret without holding one.
LABEL_SUFFIX = {"url", "uri", "name", "names", "id", "ids", "file", "filename", "path", "dir", "type", "types", "length",
                "len", "size", "min", "max", "count", "limit", "expiry", "expires", "expiration", "ttl", "duration",
                "header", "field", "endpoint", "prefix", "suffix", "policy", "regex", "pattern", "label", "placeholder",
                "error", "message", "msg", "text", "title", "hint", "description", "desc", "ref", "reference", "arn",
                "version", "format", "algorithm", "alg", "hash", "digest", "fingerprint", "provider", "manager", "store",
                "scope", "scopes", "class", "selector", "icon", "column", "table", "input", "strength", "status", "index",
                "backend", "startswith", "contains", "engine", "help", "tooltip", "rule", "rules", "validator", "encoding", "page", "route"}
LABEL_ANYWHERE = re.compile(r"public[_-]?key|publishable|tokeniz|keyword|secretar|keyboard|passwordless", re.I)
# Values built only from these words are labels, types or settings.
FILLER = set("password passwd pwd pass passphrase secret secrets token tokens key keys api access auth oauth client user "
             "username name reset forgot new old current confirm confirmation refresh id type field input text bearer csrf "
             "xsrf jwt private public credential credentials header cookie session string str bool boolean number integer "
             "object array required optional enabled disabled inherit default unset external always never none null "
             "undefined true false value change update invalid valid missing hash hidden show hide plain sha sha256 sha512 "
             "md5 bcrypt hs256 rs256 basic aws github google generate generated env var variable the a an is must be "
             "please enter not and or to of for x".split())

PLACEHOLDER = re.compile(
    r"example|change[_-]?(?:me|this|it)|your|placeholder|dummy|fake[_-]|mock[_-]|redacted|replace|insert[_-]|x{4,}|\*{3,}|\.{3}|"
    r"<[A-Za-z][\w .-]*>|\$\{|\{\{|\$\(|#\{|%\(|%s|%\w+%|^\{.*\}$|^\$|^@\w+[./]|^!\w+$|^[&*]\w+$|^ENC\[|"
    r"0123456789|1234567890|abcdefghij|^todo|^fixme", re.I)
CODE_REF = re.compile(r"^(?:process\.env|os\.|env\.|import\.meta|self\.|this\.|config\.|var\.|local\.|data\.|secrets\.|"
                      r"vault:|op://|arn:|projects/|ssm:)|^[A-Za-z_][\w.]*\(.*\)[;,]?$")


def entropy(s: str) -> float:
    """Shannon entropy in bits per character: random strings score high."""
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


def looks_random(v: str) -> bool:
    return (len(v) >= 16 and v.isascii() and not re.search(r"\s", v) and entropy(v) >= 3.0
            and bool(re.search(r"\d", v)) and bool(re.search(r"[A-Za-z]", v)))


def is_placeholder(v: str) -> bool:
    return bool(PLACEHOLDER.search(v)) or len(set(v)) <= 2 or (len(v) >= 16 and entropy(v) < 2.0)


# Fake credentials are normal in tests, docs, templates and translations: report them one level lower.
SAMPLE_PATH = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|e2e|specs?|fixtures?|mocks?|testdata|playwright|docs?|examples?|"
    r"locales?|i18n|translations?|lang)/|"
    r"(?:^|/)test_[^/]*$|[._-](?:test|tests|spec|e2e|example|sample|template|dist)(?:\.[^/]*)?$|\.(?:md|rst|adoc)$", re.I)
# Checksums in lock files look random and sit next to names like "reset_password".
LOCK_FILE = re.compile(r"\.lock$|(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|go\.sum)$")


def words(s: str) -> list:
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+\d*|\d+", s)]


def judge_variable(name: str, value: str, strict: bool):
    """Severity for `name = value`, or None when it isn't a hardcoded secret.

    strict: only accept random-looking values (used for prose and unknown files).
    """
    name_words = words(name)
    if LABEL_ANYWHERE.search(name) or (name_words and name_words[-1] in LABEL_SUFFIX):
        return None
    if is_placeholder(value) or CODE_REF.search(value):
        return None
    if re.search(r"conn(?:ection)?[_-]?str", name, re.I):
        m = re.search(r"(?:password|pwd|accountkey|sharedaccesskey)\s*=\s*([^;]+)", value, re.I)
        return "high" if m and not is_placeholder(m.group(1)) else None
    if re.match(r"[a-z][a-z0-9+.-]*://", value, re.I):
        return None  # credentials inside URLs have their own rule
    if re.fullmatch(r"[\^~]?v?\d+(?:\.\d+)+[\w.+-]*", value):
        return None  # version number
    if value[0] in "),;]}" and re.search(r"[=(;]", value):
        return None  # code between two strings on a minified line
    if value.startswith(("/", "./", "../", "~/")) and value.count("/") >= 2 and not re.search(r"[+=]", value):
        return None  # file path
    if len(value) >= 40 and value.isascii() and re.search(r"\d", value) and entropy(value) >= 4.8:
        return "high"  # such as WordPress salts, which contain spaces
    if looks_random(value):
        # Long all-lowercase words joined by separators are identifiers.
        parts = re.split(r"[-_./:]", value)
        if len(parts) >= 3 and all(re.fullmatch(r"[a-z]+|[A-Z]+|v?\d{1,4}", p) for p in parts):
            return None if strict or not WEAK_OK.search(name) else "medium"
        return "high"
    if strict or not WEAK_OK.search(name):
        return None
    if re.fullmatch(r"[a-z]{4}(?: [a-z]{4}){3}", value):
        return "high"  # Google app password
    if re.search(r"\s", value) or not value.isascii():
        return None  # interface text
    if all(w in FILLER or w in name_words for w in words(value)) and not re.search(r"\d", value):
        return None
    if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value) and not re.search(r"\d", value):
        return None  # dotted lookup such as auth.forgot_password
    return "low" if value.isalpha() and len(value) < 12 else "medium"


# --------------------------------------------------------------------------
# Logins: a password together with (usually) the username it belongs to.
# --------------------------------------------------------------------------

_TWO_ARGS = (r"[\"'](?P<u>[^\"'\r\n]{1,200})[\"']\s{0,10},\s{0,10}"
             r"[\"'](?P<v>[^\"'\r\n]{4,200})[\"']")
_USER_WORD = r"(?:user(?:[ _-]?name)?|login|e-?mail|account|usr)"

# (rule id, description, regex, keywords). Group v is the password, group u the username.
LOGIN_RULES = [
    ("login-in-code", "Login written in code", re.compile(
        r"(?:\b\w{0,20}(?:log_?in|sign_?in\w{0,30}|authenticate|auth|credentials?|authentication)\(|\bauth\s?=\s?\()"
        r"\s{0,10}" + _TWO_ARGS, re.I), ("log", "sign", "auth", "credential")),
    ("login-in-code", "Database login written in code", re.compile(
        r"\b(?:mysqli?(?:_connect)?|PDO|getConnection|(?:pymysql|MySQLdb|psycopg2?)\.connect)\(\s{0,10}"
        r"[^,\r\n]{1,300},\s{0,10}" + _TWO_ARGS), ("mysql", "PDO", "getConnection", "psycopg")),
    ("login-in-command", "Login in a command", re.compile(
        r"\bcurl\b[^\r\n|;]{0,400}?\s(?:-u|--user)[ =]?[\"']?(?P<u>[^\s:\"']{1,200}):(?P<v>[^\s\"']{3,200})"), ("curl",)),
    ("login-in-command", "Password in a command", re.compile(
        r"\bsshpass\s{1,5}-p\s{0,5}[\"']?(?P<v>[^\s\"']{3,200})"), ("sshpass",)),
    ("login-in-command", "Database login in a command", re.compile(
        r"\b(?:mysql|mariadb)\w{0,10}\b[^\r\n|;]{0,120}?\s-u\s{0,5}[\"']?(?P<u>[^\s\"']{1,100})[\"']?"
        r"[^\r\n|;]{0,60}?\s-p[\"']?(?P<v>[^\s\"']{3,200})"), ("mysql", "mariadb")),
    ("login-in-command", "Login in a command", re.compile(
        r"\b(?:docker|podman|registry|az|oc)\s{1,5}login\b[^\r\n|;]{0,300}?\s(?:-p|--password)[ =][\"']?"
        r"(?P<v>[^\s\"']{3,200})"), (" login",)),
    ("login-in-sql", "Database user's password", re.compile(
        r"\b(?:USER|ROLE)\s{1,5}(?:IF\s+NOT\s+EXISTS\s+)?[\"'`]?(?P<u>[\w.-]{1,100})[^;\r\n]{0,150}?"
        r"\b(?:IDENTIFIED\b[^;'\r\n]{0,60}\bBY|PASSWORD)\s{1,5}'(?P<v>[^'\r\n]{3,200})'", re.I), ("identified", "password")),
]
BASIC_AUTH = re.compile(r"\bBasic\s{1,3}(?P<v>[A-Za-z0-9+/]{8,400}={0,2})(?![A-Za-z0-9+/=])", re.I)
SQL_INSERT = re.compile(r"\bINSERT\s+INTO\s+[\w.\"`\[\]]{1,150}\s{0,10}\((?P<cols>[^()]{1,2000})\)\s{0,10}VALUES\s{0,10}", re.I)
SQL_ROW = re.compile(r"\s*,?\s*\(((?:'(?:[^'\\]|\\.|'')*'|[^()'])*)\)")
SQL_VALUE = re.compile(r"\s*(?:'((?:[^'\\]|\\.|'')*)'|([^,']*))\s*(?:,|$)")
# bob@mail.com:hunter22 on its own, the usual format of leaked password lists
COMBO = re.compile(r"(?:^|[\s|:;,])(?P<u>[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,4}[A-Za-z]{2,24})[:|;](?P<v>[^\s:|;/]{6,100})[ \t\r]*$", re.M)
# Username: bob / Password: hunter22 on nearby lines of a note, log or dump
NOTE = re.compile(r"\b" + _USER_WORD + r"[*_\"' ]{0,4}[:=][*_ \t]{0,6}(?P<u>[^\s,;|]{2,200})[ \t,;|/]{0,5}(?:\r?\n[^\r\n]{0,200}?){0,3}?"
                  r"\b(?:password|passwd|pass|pwd|pw)[*_\"' ]{0,4}[:=][*_ \t]{0,6}(?P<v>[^\s,;|]{4,200})", re.I)
PASSWORD_COLUMN = re.compile(r"(?:\w+[_ .-])?(?:password|passwd|pwd|pass)(?:[_ ]?(?:plain|text|value))?", re.I)
USER_COLUMN = re.compile(r"(?:\w+[_ .-])?" + _USER_WORD + r"(?:[_ ]?(?:address|id))?", re.I)
LOGIN_KINDS = {
    "login-in-code": 'login("bob", "..."), database connections and similar calls',
    "login-in-command": "curl -u, sshpass, mysql -p, docker login",
    "login-in-sql": "CREATE USER ... IDENTIFIED BY, ALTER ROLE ... PASSWORD",
    "login-in-text": "Username and password written in notes, logs or docs",
    "login-list": "Password exports, email:password lists, SQL dumps of a users table",
    "basic-auth": "Username and password in an HTTP Basic auth header",
}
TRIVIAL = FILLER | {"admin", "root", "guest", "demo", "postgres", "mysql", "foo", "bar", "baz", "foobar", "1234", "12345",
                    "123456", "passw0rd"}


def judge_login(user: str, password: str):
    """Severity of a username and password pair, or None if it isn't a real one."""
    user = user or ""
    if is_placeholder(password) or CODE_REF.search(password) or not password.isascii() or re.search(r"\s", password):
        return None
    if re.search(r"your|placeholder|^[<$%{]", user, re.I) or password.startswith("/") or "://" in password:
        return None
    if password.lower() in TRIVIAL or password.lower() == user.lower() or "example" in user.lower():
        return "low"
    return "high" if len(password) >= 6 and re.search(r"[^A-Za-z]", password) else "medium"


def mask_user(user: str) -> str:
    """Enough to recognise the account without publishing somebody's address."""
    if not user:
        return ""
    name, at, domain = user.partition("@")
    return f"for {name[0]}***{at}{domain}" if at else f"for {user[:40]}"


def bulk(entries: list, rule: str, desc: str):
    """One finding for a whole list of logins: [(start, end, user, password)]."""
    good = [e for e in entries if judge_login(e[2], e[3]) not in (None, "low")]
    if good:
        start, end, user, _ = good[0]
        note = f"{len(good)} logins in this list, starting here" if len(good) > 1 else ""
        # The digest covers every password, so a baseline doesn't hide logins added later.
        yield start, end, rule, desc, "critical", mask_user(user), note, "\n".join(e[3] for e in good)


def column_pair(columns: list):
    """Positions of the username and password columns, or None."""
    names = [c.strip(" \t\r\n\"'`[]\ufeff") for c in columns]
    pw = next((i for i, c in enumerate(names) if PASSWORD_COLUMN.fullmatch(c)), None)
    user = next((i for i, c in enumerate(names) if USER_COLUMN.fullmatch(c)), None)
    return None if pw is None or user is None else (user, pw)


def csv_logins(text: str):
    """Rows of a browser or password-manager export, or any table with user and password columns."""
    header = text[:5000].split("\n", 1)[0]
    delimiter = max(",;\t|", key=header.count)
    pair = column_pair(header.split(delimiter))
    if not pair:
        return
    pos = len(header)
    try:
        for row in list(csv.reader(io.StringIO(text), delimiter=delimiter))[1:]:
            if len(row) > max(pair) and row[pair[1]]:
                user, password = row[pair[0]], row[pair[1]]
                at = text.find(password, max(pos, text.find(user, pos) + len(user) if pair[0] < pair[1] else pos))
                if at >= 0:
                    pos = at + len(password)
                    yield at, pos, user, password
    except csv.Error:
        return


def sql_logins(text: str):
    for insert in SQL_INSERT.finditer(text):
        pair = column_pair(insert.group("cols").split(","))
        pos = insert.end()
        while pair and (row := SQL_ROW.match(text, pos)):
            pos = row.end()
            values = [m for m in SQL_VALUE.finditer(row.group(1)) if m.group()]
            if len(values) > max(pair) and values[pair[1]].group(1):
                m = values[pair[1]]
                user = values[pair[0]]
                yield row.start(1) + m.start(1), row.start(1) + m.end(1), user.group(1) or user.group(2) or "", m.group(1)


def find_logins(text: str, lowered: str, kind: str):
    """Yield hits as (start, end, rule id, desc, severity, account, note, value)."""
    for rule, desc, regex, keywords in LOGIN_RULES:
        if any(k in (lowered if k.islower() else text) for k in keywords):
            for m in regex.finditer(text):
                user = m.groupdict().get("u") or ""
                severity = judge_login(user, m.group("v"))
                if severity:
                    yield (*m.span("v"), rule, desc, severity, mask_user(user), "", m.group("v"))
    if "basic " in lowered:
        for m in BASIC_AUTH.finditer(text):
            try:
                user, sep, password = base64.b64decode(m.group("v"), validate=True).decode("ascii").partition(":")
            except ValueError:
                continue
            severity = judge_login(user, password) if sep and (user + password).isprintable() else None
            if severity:
                yield (*m.span("v"), "basic-auth", "Login in a Basic auth header", severity, mask_user(user), "", m.group("v"))
    if "insert" in lowered and ("pass" in lowered or "pwd" in lowered):
        yield from bulk(list(sql_logins(text)), "login-list", "Logins in a database dump")
    if kind == "code":
        return
    if "pass" in lowered[:5000] or "pwd" in lowered[:5000]:
        yield from bulk(list(csv_logins(text)), "login-list", "Logins in a table or password export")
    if "@" in text:
        yield from bulk([(*m.span("v"), m.group("u"), m.group("v")) for m in COMBO.finditer(text)
                         if re.search(r"[A-Za-z]", m.group("v")) and re.search(r"[^A-Za-z.]", m.group("v"))
                         and not m.group("u").startswith("git@")], "login-list", "Email and password list")


# --------------------------------------------------------------------------
# Scanning text
# --------------------------------------------------------------------------

@dataclass
class Finding:
    rule: str
    desc: str
    severity: str
    path: str
    line: int
    col: int
    preview: str
    digest: str
    variable: str = ""
    note: str = ""
    commit: str = ""
    date: str = ""

    @property
    def key(self):
        return (self.rule, self.path, self.digest)


KEY_BLOCKS = {"private-key", "putty-key"}


def redact(rule: str, value: str) -> str:
    if rule in KEY_BLOCKS:
        return "(private key)"
    if len(value) < 24:
        return "*" * 8
    return f"{value[:4]}********{value[-4:]}"


def digest(value: str) -> str:
    # Deliberately short. It is enough to recognise the same secret in the same file,
    # and too little to recover a password from a baseline that gets committed.
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:5]


def jwt_role(token: str) -> str:
    try:
        body = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        return str(claims.get("role", ""))
    except (ValueError, AttributeError):
        return ""


def judge_provider(rule: Rule, m: re.Match):
    """(severity, note) for a provider match, or None to drop it."""
    value = m.group("v")
    if rule.id in KEY_BLOCKS or rule.id == "password-hash":
        return rule.severity, ""
    if is_placeholder(value):
        return None
    if rule.id == "url-password":
        if CODE_REF.search(value) or re.fullmatch(r"\{.*|:.*|%.*", value):
            return None
        host = m.group("host").lower()
        local = re.match(r"(localhost|127\.|0\.0\.0\.0|\[?::1|host\.docker)", host) or "." not in host
        if local or "example" in host or value.lower() in FILLER | {"postgres", "root", "admin"}:
            return "low", "local or throwaway credentials"
    if rule.id == "bearer-token" and not looks_random(value):
        return None
    if rule.id == "discord-bot-token" and not re.search(r"\d", value):
        return None
    if rule.id == "docker-login":
        try:
            if b":" not in base64.b64decode(value + "=" * (-len(value) % 4)):
                return None  # the format is base64("user:password")
        except ValueError:
            return None
    if rule.id == "jwt":
        role = jwt_role(value)
        if role == "service_role":
            return "critical", "Supabase service_role key: bypasses row level security"
        if role == "anon":
            return "low", "Supabase anon key: meant to be public"
    return rule.severity, ""


def file_kind(path: str) -> str:
    if IS_URL.match(path):
        ext = os.path.splitext(urlsplit(path).path)[1].lower()
        return "config" if ext in CONFIG_EXT else "code"
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    ext = os.path.splitext(name)[1]
    if name.startswith((".env", "dockerfile", ".npmrc", ".pypirc", ".envrc")) or name in ("credentials", "config"):
        return "config"
    if ext in CONFIG_EXT:
        return "config"
    return "code" if ext in CODE_EXT else "other"


def secret_regions(text: str, lowered: str) -> list:
    """Merged (start, end) ranges of lines with a secret-sounding name, plus the line after each."""
    regions = []
    pos = 0
    while m := SECRET_WORD.search(lowered, pos):
        lo = text.rfind("\n", 0, m.start()) + 1
        eol = text.find("\n", m.end())
        pos = len(text) if eol < 0 else eol + 1
        nxt = text.find("\n", pos)
        hi = len(text) if nxt < 0 else nxt
        if regions and lo <= regions[-1][1] + 1:
            regions[-1][1] = hi
        else:
            regions.append([lo, hi])
    return regions


def scan_text(text: str, path: str, first_line: int = 1) -> list:
    """Find secrets in a piece of text. Values never leave this function unredacted."""
    lowered = text.replace("\u0130", "I").lower()  # the one character whose lowercase form is longer
    hits = []  # (start, end, rule id, desc, severity, variable, note, value)

    def overlaps(start, end):
        return any(start < h[1] and h[0] < end for h in hits)

    for rule in RULES:
        if rule.path and not re.search(rule.path, path):
            continue
        if not any(k in (lowered if k.islower() else text) for k in rule.keywords):
            continue
        for m in rule.regex.finditer(text):
            verdict = judge_provider(rule, m)
            if verdict and not overlaps(*m.span("v")):
                hits.append((*m.span("v"), rule.id, rule.desc, verdict[0], "", verdict[1], m.group("v")))

    kind = file_kind(path)
    if not LOCK_FILE.search(path):
        for hit in find_logins(text, lowered, kind):
            if not overlaps(*hit[:2]):
                hits.append(hit)
        patterns = [(p, False) for p in QUOTED_PATTERNS]
        if kind != "code":
            patterns.append((BARE_VAR, kind == "other"))
        for lo, hi in secret_regions(text, lowered):
            for pattern, strict in patterns:
                for m in pattern.finditer(text, lo, hi):
                    group = "v" if m.group("v") is not None else "v2"
                    name, value = m.group("name"), m.group(group)
                    if pattern is BARE_VAR:
                        value = value.split("&")[0] if strict else value.rstrip(";,")
                        if strict and "(" in value:
                            continue
                    severity = judge_variable(name, value, strict) if value else None
                    if not severity or overlaps(*m.span(group)):
                        continue
                    note = ""
                    if PUBLIC_PREFIX.search(name):
                        note = "this variable's prefix ships it to every visitor's browser"
                    hits.append((*m.span(group), "secret-variable", "Hardcoded secret variable", severity, name, note, value))
        if kind == "other" and ("pass" in lowered or "pwd" in lowered or "pw:" in lowered):
            for m in NOTE.finditer(text):
                user, value = m.group("u").strip("\"'`*_"), m.group("v").strip("\"'`*_.")
                severity = judge_login(user, value) if len(value) >= 4 else None
                if severity and not overlaps(*m.span("v")):
                    hits.append((*m.span("v"), "login-in-text", "Login written in plain text", severity,
                                 mask_user(user), "", value))

    if not hits:
        return []
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    findings = []
    for start, _end, rule_id, desc, severity, variable, note, value in sorted(hits):
        n = bisect.bisect_right(starts, start) - 1
        line_end = starts[n + 1] if n + 1 < len(starts) else len(text)
        if IGNORE_MARK in text[starts[n]:line_end]:
            continue
        if rule_id in ("secret-variable", "password-hash") and SAMPLE_PATH.search(path):
            severity = SEVERITIES[max(0, SEVERITIES.index(severity) - 1)]
        elif rule_id.startswith("login-in") and SAMPLE_PATH.search(path):
            severity = "low"
        findings.append(Finding(rule_id, desc, severity, path, first_line + n, start - starts[n] + 1,
                                redact(rule_id, value), digest(value), variable, note))
    return findings


class AssetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.assets = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and attrs.get("src"):
            self.assets.append(attrs["src"].strip())
        rel = (attrs.get("rel") or "").lower()
        if tag == "link" and attrs.get("href") and (
                "stylesheet" in rel or "modulepreload" in rel or ("preload" in rel and attrs.get("as") == "script")):
            self.assets.append(attrs["href"].strip())


def page_assets(html: str) -> list:
    parser = AssetParser()
    parser.feed(html)
    return parser.assets


def source_map(text: str) -> list:
    """(file name, original source) pairs embedded in a JavaScript source map."""
    try:
        data = json.loads(text)
        return [(str(n), c) for n, c in zip(data["sources"], data["sourcesContent"]) if isinstance(c, str)]
    except (ValueError, KeyError, TypeError):
        return []


def session_in_page(html: str, url: str, cookies: list) -> list:
    """Session cookies whose value is also printed in the page, where any injected script can read it."""
    findings = []
    for cookie in cookies:
        name, _, value = cookie.split(";", 1)[0].partition("=")
        at = html.find(value) if len(value) >= 16 and re.search(r"sess|sid$|auth|jwt", name, re.I) else -1
        if at >= 0:
            findings.append(Finding(
                "session-in-page", "Session ID printed in the page", "high", url, html.count("\n", 0, at) + 1,
                at - html.rfind("\n", 0, at), redact("", value), digest(name), name.strip(),
                "whoever gets this value may be able to act as that visitor"))
    return findings


def decode(data: bytes):
    """Text of a file, or None if it is binary."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # PowerShell's `>` writes UTF-16
        return data.decode("utf-16", "replace")
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")


# --------------------------------------------------------------------------
# Where the text comes from: folder, staged files, git history
# --------------------------------------------------------------------------

def git_cmd(root, *args) -> list:
    # The scanned repo may be untrusted: don't let its config launch helpers.
    return ["git", "-C", str(root), "-c", "core.fsmonitor=false", "-c", "core.quotepath=off", *args]


def git(root, *args) -> bytes:
    try:
        r = subprocess.run(git_cmd(root, *args), capture_output=True)
    except FileNotFoundError:
        raise ScanError("git is not installed") from None
    if r.returncode:
        raise ScanError(f"git {args[0]} failed: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout


class Scanner:
    def __init__(self, root: Path, excludes=(), max_size=5_000_000, include_ignored=False):
        self.root = root
        self.max_size = max_size
        self.include_ignored = include_ignored
        self.excludes = [e.strip().rstrip("/") for e in excludes]
        self.scanned = 0
        self.unit = "files"
        self.warnings = []
        self.findings = []

    def load_ignore_file(self):
        f = self.root / IGNORE_FILE
        if f.is_file():
            lines = (l.strip() for l in f.read_text("utf-8", "replace").splitlines())
            self.excludes += [l.rstrip("/") for l in lines if l and not l.startswith("#")]

    def excluded(self, path: str) -> bool:
        if path.rsplit("/", 1)[-1] == BASELINE_FILE:
            return True
        parts = path.split("/")
        prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
        return any(fnmatch.fnmatch(p, e) for e in self.excludes for p in prefixes + parts)

    def scan_bytes(self, data: bytes, path: str):
        if len(data) > self.max_size:
            self.warnings.append(f"skipped {path}: larger than {self.max_size / 1e6:g} MB")
            return
        text = decode(data)
        if text is not None:
            self.scanned += 1
            self.findings += scan_text(text, path)

    # -- folder ------------------------------------------------------------

    def list_files(self, folder: Path):
        """Files to scan. Inside a git repo, gitignored files are left out unless asked for."""
        if not self.include_ignored:
            try:
                out = git(folder, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
            except ScanError:
                out = b""
            names = sorted({os.fsdecode(n) for n in out.split(b"\0") if n})
            if names:
                for name in names:
                    p = folder / name
                    if SKIP_DIRS.intersection(name.split("/")[:-1]):
                        continue
                    if p.is_dir() and not p.is_symlink():  # submodule or nested repo
                        if p.resolve() != folder.resolve():
                            yield from self.list_files(p)
                    else:
                        yield p
                return
        for base, dirs, files in os.walk(folder, onerror=lambda e: self.warnings.append(f"could not read {e.filename}")):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for f in sorted(files):
                yield Path(base) / f

    def scan_folder(self, target: Path):
        files = [target] if target.is_file() else self.list_files(target)
        for p in files:
            rel = p.name if p == target else p.relative_to(target).as_posix()
            if p.is_symlink() or not p.is_file() or self.excluded(rel):
                continue
            try:
                if p.stat().st_size > self.max_size:
                    with p.open("rb") as f:
                        if decode(f.read(8192)) is None:
                            continue  # binary
                    self.warnings.append(f"skipped {rel}: larger than {self.max_size / 1e6:g} MB")
                    continue
                self.scan_bytes(p.read_bytes(), rel)
            except OSError as e:
                self.warnings.append(f"could not read {rel}: {e.strerror}")

    # -- web page ----------------------------------------------------------

    def fetch(self, url: str):
        """(final url, text, cookies) or None. Requests only what is asked for, once, without logging in."""
        request = urllib.request.Request(url, headers={"User-Agent": f"leakscan/{VERSION}", "Accept": "*/*"})
        with urllib.request.urlopen(request, timeout=20) as r:
            data = r.read(self.max_size + 1)
            if len(data) > self.max_size:
                self.warnings.append(f"skipped {url}: larger than {self.max_size / 1e6:g} MB")
                return None
            text = decode(data)
            return None if text is None else (r.url, text, r.headers.get_all("Set-Cookie") or [])

    def scan_url(self, url: str):
        self.unit = "web files"
        try:
            page = self.fetch(url)
        except (OSError, ValueError) as e:
            raise ScanError(f"could not load {url}: {e}") from None
        if page is None:
            raise ScanError(f"{url} is not a text page")
        base, html, cookies = page
        self.scanned += 1
        self.findings += scan_text(html, base) + session_in_page(html, base, cookies)
        queue = [urljoin(base, a) for a in page_assets(html)]
        seen = {base}
        for asset in queue:  # grows as source maps turn up
            # A page must not be able to point the scanner at file:// paths.
            if asset in seen or not IS_URL.match(asset) or self.excluded(asset):
                continue
            seen.add(asset)
            try:
                got = self.fetch(asset)
            except (OSError, ValueError) as e:
                self.warnings.append(f"could not load {asset}: {e}")
                continue
            if got is None:
                continue
            final, text, _ = got
            self.scanned += 1
            sources = source_map(text) if urlsplit(asset).path.endswith(".map") else []
            for name, content in sources:
                self.findings += scan_text(content, f"{final} > {name}")
            if not sources:
                self.findings += scan_text(text, final)
            m = re.search(r"//[#@] sourceMappingURL=(\S{1,500})\s*$", text)
            if m and not m.group(1).startswith("data:"):
                queue.append(urljoin(final, m.group(1)))

    # -- staged ------------------------------------------------------------

    def scan_staged(self):
        self.unit = "staged files"
        out = git(self.root, "diff", "--cached", "--name-only", "-z", "--no-relative", "--no-ext-diff",
                  "--diff-filter=ACMRT", "--ignore-submodules=all")
        for name in (os.fsdecode(n) for n in out.split(b"\0") if n):
            if not self.excluded(name):
                self.scan_bytes(git(self.root, "cat-file", "blob", f":{name}"), name)

    # -- history -----------------------------------------------------------

    def scan_history(self):
        self.unit = "commits"
        if git(self.root, "rev-parse", "--is-shallow-repository").strip() == b"true":
            self.warnings.append("this is a shallow clone, older commits are missing (run: git fetch --unshallow)")
        cmd = git_cmd(self.root, "log", "--all", "--reverse", "--cc", "-U0", "--no-color", "--no-ext-diff",
                      "--no-textconv", "--no-show-signature", "--no-notes", "--src-prefix=a/", "--dst-prefix=b/",
                      "--format=%x01%H %cs%n%w(0,4,4)%B")
        seen = set()
        with tempfile.TemporaryFile() as err:
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err) as proc:
                for commit, date, path, line, text in self._history_blocks(proc.stdout):
                    if path and self.excluded(path):
                        continue
                    for f in scan_text(text, path or "(commit message)", line):
                        if f.key not in seen:  # oldest commit first, so this is where it appeared
                            seen.add(f.key)
                            f.commit, f.date = commit, date
                            self.findings.append(f)
            if proc.returncode:
                err.seek(0)
                raise ScanError("git log failed: " + err.read().decode("utf-8", "replace").strip())

    def _history_blocks(self, stream):
        """Yield (commit, date, path, first line, added text) for each hunk and commit message."""
        commit = date = path = ""
        message = []
        for raw in stream:
            if raw.startswith(b"\x01"):
                if message:
                    yield commit, date, "", 1, "".join(message)
                commit, date = raw[1:].decode().split()
                path, message = "", []
                self.scanned += 1
            elif raw.startswith(b"    ") and not path:
                message.append(raw[4:].decode("utf-8", "replace"))
            elif raw.startswith(b"diff --"):
                if message:
                    yield commit, date, "", 1, "".join(message)
                message, path = [], ""
            elif raw.startswith(b"+++ "):
                path = self._diff_path(raw[4:])
            elif raw.startswith(b"@@"):
                first, text = self._read_hunk(raw, stream)
                if len(text) > self.max_size:
                    self.warnings.append(f"skipped {path} in {commit[:10]}: larger than {self.max_size / 1e6:g} MB")
                elif text and b"\0" not in text[:8192]:
                    yield commit, date, path, first, text.decode("utf-8", "replace")
        if message:
            yield commit, date, "", 1, "".join(message)

    @staticmethod
    def _diff_path(raw: bytes) -> str:
        s = raw.rstrip(b"\r\n").rstrip(b"\t")
        if s.startswith(b'"'):
            s = re.sub(rb"\\([0-7]{3}|.)", lambda m: bytes([int(m[1], 8)]) if len(m[1]) == 3 else
                       {b"n": b"\n", b"t": b"\t"}.get(m[1], m[1]), s.strip(b'"'))
        return s[2:].decode("utf-8", "replace") if s.startswith(b"b/") else ""

    @staticmethod
    def _read_hunk(header: bytes, stream):
        """Read one hunk by its line counts, because added code can itself look like a diff header.

        Merge commits have one prefix column per parent (@@@ for two). Lines that are new
        compared with every parent were typed during the merge, so only those are collected.
        """
        ranges = header.split(b"@@", 1)[1].lstrip(b"@").split(b"@@", 1)[0].split()
        counts = [int(r.split(b",")[1]) if b"," in r else 1 for r in ranges]
        first = int(ranges[-1].split(b",")[0][1:])
        parents = len(ranges) - 1
        old, new = counts[:-1], counts[-1]
        blocks, line_no, start = [], first, None
        while new > 0 or any(c > 0 for c in old):
            raw = next(stream, None)
            if raw is None:
                raise ScanError("git log output ended unexpectedly")
            if raw.startswith(b"\\"):  # "\ No newline at end of file"
                continue
            prefix, body = raw[:parents], raw[parents:]
            removed = b"-" in prefix
            for i in range(parents):
                if prefix[i:i + 1] == (b"-" if removed else b" "):
                    old[i] -= 1
            if removed:
                continue
            new -= 1
            if prefix == b"+" * parents:
                start = line_no if start is None else start
                blocks.append(body)
            elif start is not None:
                blocks.append(b"\n")  # keep line numbers right
            line_no += 1
        return start or first, b"".join(blocks)


# --------------------------------------------------------------------------
# Baseline, reports, command line
# --------------------------------------------------------------------------

def load_baseline(path: Path) -> set:
    if not path.is_file():
        return set()
    try:
        return {(e["rule"], e["path"], e["digest"]) for e in json.loads(path.read_text("utf-8"))["accepted"]}
    except (ValueError, KeyError, TypeError) as e:
        raise ScanError(f"{path} is not a valid baseline ({e!r})") from None


def save_baseline(path: Path, keys: set):
    entries = [dict(zip(("rule", "path", "digest"), k)) for k in sorted(keys)]
    path.write_text(json.dumps({"version": 1, "accepted": entries}, indent=2) + "\n", "utf-8")


def clean(s: str) -> str:
    """Stop file names from the scanned repo writing escape codes to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in s)


COLOURS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}


def report_text(findings, colour: bool) -> str:
    paint = (lambda s, c: f"\033[{c}m{s}\033[0m") if colour else (lambda s, c: s)
    out = []
    for f in findings:
        what = f.desc + (f" {clean(f.variable)}" if f.variable else "")
        out.append(f"{paint(f.severity.upper().ljust(8), COLOURS[f.severity])}  {paint(what, '1')}")
        where = f"{clean(f.path)}:{f.line}:{f.col}"
        if f.commit:
            where += f"  (added in {f.commit[:10]}, {f.date})"
        out.append(f"          {where}\n          {clean(f.preview)}")
        if f.note:
            out.append(f"          note: {f.note}")
        out.append("")
    return "\n".join(out)


def as_dict(f: Finding) -> dict:
    d = {"rule": f.rule, "description": f.desc, "severity": f.severity, "path": f.path, "line": f.line,
         "column": f.col, "preview": f.preview}
    d.update({k: v for k, v in (("variable", f.variable), ("note", f.note), ("commit", f.commit), ("date", f.date)) if v})
    return d


def report_sarif(findings) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    score = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}
    rules = {f.rule: {"id": f.rule, "shortDescription": {"text": f.desc}, "properties": {
        "tags": ["security"], "security-severity": score[f.severity]}} for f in findings}
    results = [{
        "ruleId": f.rule, "level": level[f.severity],
        "message": {"text": f"{f.desc} {f.variable}".strip() + f": {f.preview}" + (f" ({f.note})" if f.note else "")},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                            "region": {"startLine": f.line, "startColumn": f.col}}}],
    } for f in findings]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "leakscan", "version": VERSION, "rules": list(rules.values())}},
                  "results": results}]}, indent=2)


def install_hook(root: Path) -> str:
    hook = Path(os.fsdecode(git(root, "rev-parse", "--git-path", "hooks").strip()))
    hook = (hook if hook.is_absolute() else root / hook) / "pre-commit"
    if hook.exists() or hook.is_symlink():
        raise ScanError(f"{hook} already exists. Add this line to it yourself:\n"
                        f"  {hook_command()} || exit 1")
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(f"#!/bin/sh\n# Installed by leakscan. Blocks commits that contain secrets.\nexec {hook_command()}\n")
    hook.chmod(0o755)
    return f"Installed {hook}. Commits containing secrets will now be blocked."


def hook_command() -> str:
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(Path(__file__).resolve()))} --staged"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="leakscan", description="Find leaked API keys, logins and hardcoded secret variables.",
                                epilog="Exit code: 0 clean, 1 secrets found, 2 scan failed.")
    p.add_argument("path", nargs="?", default=".", help="folder, file or web page to scan (default: current folder)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="scan files staged for commit")
    mode.add_argument("--history", action="store_true", help="scan every commit on every branch")
    mode.add_argument("--install-hook", action="store_true", help="add a git pre-commit hook that runs --staged")
    mode.add_argument("--list-rules", action="store_true", help="show what can be detected")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--min-severity", choices=SEVERITIES, default="medium", help="hide anything below this (default: medium)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths (repeatable)")
    p.add_argument("--include-ignored", action="store_true", help="also scan files listed in .gitignore")
    p.add_argument("--max-size", type=float, default=5, metavar="MB", help="skip bigger files (default: 5)")
    p.add_argument("--update-baseline", action="store_true",
                   help=f"accept everything found now, recording it in {BASELINE_FILE}")
    p.add_argument("--version", action="version", version=VERSION)
    return p


def run(args) -> int:
    if args.list_rules:
        for r in RULES:
            print(f"{r.severity:9} {r.id:27} {r.desc}")
        for rule_id, what in LOGIN_KINDS.items():
            print(f"{'varies':9} {rule_id:27} {what}")
        print(f"{'high':9} {'session-in-page':27} Session cookie value printed in a web page")
        print(f"{'varies':9} {'secret-variable':27} Hardcoded value in a variable named like a secret")
        return 0

    is_url = bool(IS_URL.match(args.path))
    if is_url and (args.staged or args.history or args.install_hook):
        raise ScanError("this option needs a folder, not a web address")
    target = Path("." if is_url else args.path)
    if not target.exists():
        raise ScanError(f"{target} does not exist")
    root = target if target.is_dir() else target.parent
    if args.staged or args.history or args.install_hook:
        root = Path(os.fsdecode(git(root, "rev-parse", "--show-toplevel").rstrip(b"\n")))
    if args.install_hook:
        print(install_hook(root))
        return 0

    scanner = Scanner(root, args.exclude, int(args.max_size * 1e6), args.include_ignored)
    scanner.load_ignore_file()
    if is_url:
        scanner.scan_url(args.path)
    elif args.staged:
        scanner.scan_staged()
    elif args.history:
        scanner.scan_history()
    else:
        scanner.scan_folder(target)

    baseline_path = root / BASELINE_FILE
    baseline = load_baseline(baseline_path)
    threshold = SEVERITIES.index(args.min_severity)
    visible = [f for f in scanner.findings if SEVERITIES.index(f.severity) >= threshold]
    hidden = len(scanner.findings) - len(visible)
    if args.update_baseline:
        save_baseline(baseline_path, baseline | {f.key for f in visible})
        print(f"Accepted {len(visible)} finding(s) in {baseline_path}")
        return 0
    findings = [f for f in visible if f.key not in baseline]
    accepted = len(visible) - len(findings)
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.path, f.line))

    if args.format == "json":
        print(json.dumps({"findings": [as_dict(f) for f in findings], "scanned": scanner.scanned, "unit": scanner.unit,
                          "below_threshold": hidden, "accepted": accepted, "warnings": scanner.warnings}, indent=2))
    elif args.format == "sarif":
        print(report_sarif(findings))
    elif findings:
        print(report_text(findings, sys.stdout.isatty() and "NO_COLOR" not in os.environ))

    # The summary goes to stderr so JSON and SARIF output stay parseable.
    say = lambda s: print(clean(s), file=sys.stderr)
    sys.stdout.flush()
    for w in scanner.warnings:
        say(f"warning: {w}")
    extras = []
    if hidden:
        extras.append(f"{hidden} below {args.min_severity} severity hidden")
    if accepted:
        extras.append(f"{accepted} already accepted in the baseline")
    say(f"{len(findings) or 'No'} secret{'' if len(findings) == 1 else 's'} found in {scanner.scanned} {scanner.unit}"
        + (f" ({', '.join(extras)})" if extras else ""))
    if findings:
        say("Revoke each real key and change each real password first. Deleting the line is not enough: "
            "anything ever pushed stays in git history.")
        if args.staged:
            say(f"False alarm? Put {IGNORE_MARK} in a comment on that line.")
    return 1 if findings else 0


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    try:
        return run(build_parser().parse_args(argv))
    except (ScanError, OSError) as e:
        print(f"leakscan: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
