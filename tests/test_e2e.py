#!/usr/bin/env python3
"""End-to-end tests: the real `cred-brokerd` daemon + the real `cred` CLI, driven against
a fake `bw` (see tests/fake-bw). No real Bitwarden, no network.

Run:  python3 -m unittest discover -s tests -v
"""
import json, os, shutil, socket, subprocess, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
CRED = os.path.join(REPO, "cred")
DAEMON = os.path.join(REPO, "cred-brokerd.py")
FAKE_BW = os.path.join(HERE, "fake-bw")
VAULT = os.path.join(HERE, "vault.json")
PW = "correct-pw"


class E2E(unittest.TestCase):
    AUTOLOCK_HOURS = 8          # subclasses override; 0 disables the timer entirely

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="credtest-")
        cfg = {"run_dir": self.tmp, "bw_bin": FAKE_BW, "proxy": None,
               "autolock_hours": self.AUTOLOCK_HOURS, "sync_ttl_seconds": 60}
        self.cfg_path = os.path.join(self.tmp, "config.json")
        with open(self.cfg_path, "w") as f:
            json.dump(cfg, f)
        os.chmod(FAKE_BW, 0o755)
        self.env = dict(os.environ)
        # A per-test copy: add, archive and rename write to the vault.
        self.vault = os.path.join(self.tmp, "vault.json")
        shutil.copy(VAULT, self.vault)
        self.env.update(CRED_CONFIG=self.cfg_path, FAKE_BW_VAULT=self.vault)
        self.dlog = open(os.path.join(self.tmp, "daemon.err"), "w")
        self.proc = subprocess.Popen([sys.executable, DAEMON], env=self.env,
                                     stdout=self.dlog, stderr=self.dlog)
        sock = os.path.join(self.tmp, "cred.sock")
        for _ in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.05)
        else:
            self.fail("daemon did not create socket; see " + self.dlog.name)

    def tearDown(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
        self.dlog.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cred(self, *args, pw=None):
        p = subprocess.run([sys.executable, CRED, *args], env=self.env,
                           capture_output=True, text=True,
                           input=(pw + "\n") if pw is not None else None)
        return p.returncode, p.stdout, p.stderr

    # ---- the full lifecycle, in order (the daemon is stateful) --------------
    def test_full_lifecycle(self):
        # locked at start
        rc, o, e = self.cred("status")
        self.assertTrue(o.startswith("cred: LOCKED"), o)

        # wrong master password -> ERROR, still locked
        rc, o, e = self.cred("unlock", "github.com", pw="wrong-pw")
        self.assertIn("cred: ERROR", o)
        self.assertNotEqual(rc, 0)
        rc, o, e = self.cred("status")
        self.assertTrue(o.startswith("cred: LOCKED"), o)

        # unlock one item
        rc, o, e = self.cred("unlock", "github.com", pw=PW)
        self.assertIn("cred: UNLOCKED  scopes=[github.com]", o)
        rc, o, e = self.cred("status")
        self.assertIn("scopes=[github.com]", o)

        # -c form: shell expands "$CRED" -> the real secret reaches the child
        rc, o, e = self.cred("with", "github.com", "-c", 'printf "%s" "$CRED"')
        self.assertEqual(o, "gh-secret")
        self.assertIn("cred: OK  item=github.com", e)
        self.assertNotIn("gh-secret", self.cred("status")[1])  # never leaks into other output

        # -- form: child reads $CRED from its ENVIRONMENT (no shell, no argv leak)
        rc, o, e = self.cred("with", "github.com", "--", sys.executable, "-c",
                             "import os,sys; sys.stdout.write(os.environ['CRED'])")
        self.assertEqual(o, "gh-secret")

        # fetch of an un-authorized item -> DENIED, names what IS authorized
        rc, o, e = self.cred("with", "aws-prod", "-c", 'printf "%s" "$CRED"')
        self.assertTrue(o.startswith("cred: DENIED  item=aws-prod  reason=not-authorized"), o)
        self.assertIn("authorized=[github.com]", o)
        self.assertEqual(rc, 2)

        # additive unlock: authorize a second item WITHOUT evicting the first
        rc, o, e = self.cred("unlock", "aws-prod", pw=PW)
        self.assertIn("cred: UNLOCKED  scopes=[aws-prod, github.com]", o)
        rc, o, e = self.cred("with", "aws-prod", "-c", 'printf "%s" "$CRED"')
        self.assertEqual(o, "aws-secret")
        # ...and the first is still fetchable
        rc, o, e = self.cred("with", "github.com", "-c", 'printf "%s" "$CRED"')
        self.assertEqual(o, "gh-secret")

        # ambiguous name -> AMBIGUOUS (before any authorization check)
        rc, o, e = self.cred("with", "dup.example", "-c", 'printf "%s" "$CRED"')
        self.assertTrue(o.startswith("cred: AMBIGUOUS  item=dup.example"), o)

        # unknown item -> NOT-FOUND
        rc, o, e = self.cred("with", "ghost", "-c", 'printf "%s" "$CRED"')
        self.assertTrue(o.startswith("cred: NOT-FOUND  item=ghost"), o)

        # authorized but item has no password -> ERROR no-password
        rc, o, e = self.cred("unlock", "nopw-item", pw=PW)
        self.assertIn("scopes=[aws-prod, github.com, nopw-item]", o)
        rc, o, e = self.cred("with", "nopw-item", "-c", 'printf "%s" "$CRED"')
        self.assertIn("cred: ERROR", o)
        self.assertIn("no-password", o)

        # find while unlocked -> live results, metadata only (no password ever)
        rc, o, e = self.cred("find", "github")
        self.assertTrue(o.startswith("cred: FOUND"), o)
        self.assertIn("id-github", o)
        self.assertNotIn("gh-secret", o)

        # sync -> SYNCED
        rc, o, e = self.cred("sync")
        self.assertTrue(o.startswith("cred: SYNCED  count="), o)

        # lock clears the session
        rc, o, e = self.cred("lock")
        self.assertEqual(o.strip(), "cred: LOCKED")
        rc, o, e = self.cred("status")
        self.assertTrue(o.startswith("cred: LOCKED"), o)

        # find while locked -> served from the cached catalog (seeded on unlock/sync)
        rc, o, e = self.cred("find", "github")
        self.assertTrue(o.startswith("cred: FOUND"), o)
        self.assertIn("id-github", o)
        self.assertNotIn("gh-secret", o)

    # ---- independent checks (no session state needed) ----------------------
    def test_get_refused_when_not_a_tty(self):
        # cred's stdout is a pipe here -> get must refuse BEFORE fetching a secret
        self.cred("unlock", "github.com", pw=PW)
        rc, o, e = self.cred("get", "github.com")
        self.assertNotEqual(rc, 0)
        self.assertIn("not-a-tty", e)
        self.assertNotIn("gh-secret", o)
        self.assertNotIn("gh-secret", e)

    def test_with_usage_error(self):
        rc, o, e = self.cred("with", "github.com")     # no -c and no --
        self.assertNotEqual(rc, 0)
        self.assertIn("usage", (o + e).lower())

    def test_wildcard_scope_authorizes_everything(self):
        # "*" is the explicit blanket grant. It still needs the master password, so an agent
        # cannot reach it on its own; what it changes is the blast radius of one human unlock.
        rc, o, e = self.cred("unlock", "*", pw=PW)
        self.assertIn("cred: UNLOCKED", o)
        for item, secret in (("github.com", "gh-secret"), ("aws-prod", "aws-secret")):
            rc, o, e = self.cred("with", item, "-c", 'printf %s "$CRED"')
            self.assertEqual(o, secret, "wildcard should authorize " + item)

    def test_wildcard_still_needs_the_master_password(self):
        rc, o, e = self.cred("unlock", "*", pw="wrong-pw")
        self.assertIn("cred: ERROR", o)
        self.assertNotEqual(rc, 0)
        rc, o, e = self.cred("with", "github.com", "-c", 'printf %s "$CRED"')
        self.assertNotEqual(rc, 0)
        self.assertNotIn("gh-secret", o + e)

    def test_card_item_gives_number_and_card_fields(self):
        self.cred("unlock", "test-visa", pw=PW)
        rc, o, e = self.cred("with", "test-visa", "-c",
                             'printf "%s|%s|%s|%s|%s" "$CRED" "$CRED_CARD_EXP_MONTH" "$CRED_CARD_EXP_YEAR" '
                             '"$CRED_CARD_CVV" "$CRED_CARD_NAME"')
        self.assertEqual(o, "4111111111111111|11|2030|123|Card Holder")

    def test_custom_fields_reach_the_env_only(self):
        self.cred("unlock", "bank.example", pw=PW)
        rc, o, e = self.cred("with", "bank.example", "-c",
                             'printf "%s|%s|%s" "$CRED" "$CRED_FIELD_PIN" "$CRED_FIELD_SECURITY_ANSWER"')
        self.assertEqual(o, "bank-secret|123456|blue")
        self.assertNotIn("123456", e)
        rc, o, e = self.cred("find", "bank.example")
        self.assertNotIn("123456", o + e)

    # ---- add: an agent registers an account without ever holding the password ----
    def test_add_generates_stores_and_authorizes(self):
        rc, o, e = self.cred("add", "portal.example", "--username", "me@x", "--uri",
                             "https://portal.example", "--generate")
        self.assertTrue(o.startswith("cred: LOCKED"), o)          # needs an open session first
        self.assertNotEqual(rc, 0)
        self.cred("unlock", "github.com", pw=PW)                   # any unlock opens the session
        rc, o, e = self.cred("add", "portal.example", "--username", "me@x", "--uri",
                             "https://portal.example", "--generate")
        self.assertTrue(o.startswith("cred: ADDED  item=portal.example  id=id-"), o)
        self.assertEqual(rc, 0)
        # the item is in the vault with the metadata, and find never shows the password
        rc, o, e = self.cred("find", "portal.example")
        self.assertIn("portal.example  | user=me@x  | https://portal.example", o)
        # authorized without a second unlock; the secret is a real generated password
        rc, o, e = self.cred("with", "portal.example", "-c", 'printf "%s" "$CRED"')
        self.assertEqual(rc, 0, o + e)
        self.assertEqual(len(o), 24)
        self.assertTrue(any(c.isdigit() for c in o) and any(c in "-_!@#$%" for c in o), o)
        self.assertNotIn(o, self.cred("find", "portal.example")[1])
        self.assertNotIn(o, self.cred("status")[1])
        # stable: a second fetch returns the same value (it is stored, not regenerated)
        self.assertEqual(self.cred("with", "portal.example", "-c", 'printf "%s" "$CRED"')[1], o)
        # a second add with the same name is refused, not duplicated
        rc, o2, e = self.cred("add", "portal.example", "--username", "other", "--generate")
        self.assertTrue(o2.startswith("cred: EXISTS  item=portal.example"), o2)
        self.assertEqual(rc, 2)
        with open(self.vault) as f:
            self.assertEqual(len([i for i in json.load(f) if i["name"] == "portal.example"]), 1)

    def test_add_from_file_stores_exactly_that_secret(self):
        self.cred("unlock", "github.com", pw=PW)
        pw_file = os.path.join(self.tmp, "existing.txt")
        with open(pw_file, "w") as f:
            f.write("pre-existing-secret\n")
        rc, o, e = self.cred("add", "legacy.example", "--username", "u", "--from-file", pw_file)
        self.assertTrue(o.startswith("cred: ADDED  item=legacy.example"), o)
        self.assertIn("password stored", o)
        rc, o, e = self.cred("with", "legacy.example", "-c", 'printf "%s" "$CRED"')
        self.assertEqual(o, "pre-existing-secret")
        # an empty file stores nothing
        open(pw_file, "w").close()
        rc, o, e = self.cred("add", "empty.example", "--username", "u", "--from-file", pw_file)
        self.assertIn("empty-secret", o)
        self.assertNotEqual(rc, 0)

    def test_add_usage(self):
        rc, o, e = self.cred("add", "x.example", "--username", "u")          # no source
        self.assertNotEqual(rc, 0); self.assertIn("usage", (o + e).lower())
        rc, o, e = self.cred("add", "x.example", "--generate", "--from-file", "/dev/null")   # two sources
        self.assertNotEqual(rc, 0); self.assertIn("usage", (o + e).lower())

    def test_unlock_requires_item(self):
        # The bare no-argument form is gone; whole-vault access is the explicit "*" scope above.
        rc, o, e = self.cred("unlock")
        self.assertNotEqual(rc, 0)
        self.assertIn("usage", (o + e).lower())

    def test_archive_and_rename_need_authorization(self):
        self.cred("unlock", "github.com", pw=PW)
        for args in (("archive", "aws-prod"), ("unarchive", "aws-prod"), ("rename", "aws-prod", "x")):
            rc, o, e = self.cred(*args)
            self.assertNotEqual(rc, 0)
            self.assertIn("cred: DENIED  item=aws-prod", o)
        with open(self.vault) as f:
            self.assertIn("aws-prod", [i["name"] for i in json.load(f)])

    def test_rename_keeps_the_secret_and_never_prints_it(self):
        self.cred("unlock", "github.com", "id-github", pw=PW)
        rc, o, e = self.cred("rename", "github.com", "[old]", "github")
        self.assertEqual(rc, 0, o + e)
        self.assertIn("cred: RENAMED  id=id-github  github.com -> [old] github", o)
        self.assertNotIn("gh-secret", o + e)
        rc, o, e = self.cred("with", "id-github", "-c", 'printf %s "$CRED"')
        self.assertEqual(o, "gh-secret")
        rc, o, e = self.cred("find", "[old]")
        self.assertIn("matches=1", o)

    def test_archive_hides_from_find_and_unarchive_brings_it_back(self):
        self.cred("unlock", "aws-prod", pw=PW)
        rc, o, e = self.cred("archive", "aws-prod")
        self.assertEqual(rc, 0, o + e)
        self.assertIn("cred: ARCHIVED  item=aws-prod  id=id-aws", o)
        self.assertIn("cred unarchive id-aws", o)
        self.assertNotIn("aws-secret", o + e)
        rc, o, e = self.cred("find", "aws-prod")
        self.assertIn("matches=0", o)
        self.assertIn("1 archived match hidden", o)
        rc, o, e = self.cred("find", "--all", "aws-prod")
        self.assertIn("matches=1", o)
        self.assertIn("aws-prod  [archived]", o)
        # still in the vault, secret intact
        rc, o, e = self.cred("with", "id-aws", "-c", 'printf %s "$CRED"')
        self.assertEqual(o, "aws-secret")
        rc, o, e = self.cred("unarchive", "id-aws")
        self.assertIn("cred: UNARCHIVED  item=aws-prod  id=id-aws", o)
        rc, o, e = self.cred("find", "aws-prod")
        self.assertIn("matches=1", o)
        self.assertNotIn("[archived]", o)

    def test_archive_reuses_the_folder(self):
        self.cred("unlock", "*", pw=PW)
        self.cred("archive", "aws-prod")
        self.cred("archive", "id-github")
        with open(self.vault + ".folders") as f:
            self.assertEqual([x["name"] for x in json.load(f)], ["Archive"])

    def test_archive_and_rename_usage(self):
        for args in (("archive",), ("unarchive",), ("rename", "github.com")):
            rc, o, e = self.cred(*args)
            self.assertNotEqual(rc, 0)
            self.assertIn("usage", (o + e).lower())


class AutolockDisabled(E2E):
    """autolock_hours = 0: the always-on configuration."""
    AUTOLOCK_HOURS = 0

    def test_status_reports_unlocked_with_the_timer_off(self):
        # seconds_left is None here. int(None) used to raise inside the daemon, so status
        # answered with an error and the CLI rendered a perfectly healthy vault as LOCKED
        # — which is also the string the vault watchdog greps for, so it alerted forever.
        self.cred("unlock", "github.com", pw=PW)
        rc, o, e = self.cred("status")
        self.assertTrue(o.startswith("cred: UNLOCKED"), o)
        self.assertIn("never (autolock off)", o)

    def test_fetch_still_works_with_the_timer_off(self):
        self.cred("unlock", "github.com", pw=PW)
        rc, o, e = self.cred("with", "github.com", "-c", 'printf %s "$CRED"')
        self.assertEqual(o, "gh-secret")


if __name__ == "__main__":
    unittest.main()


class Burst(E2E):
    """Several agents asking at once: one bw process at a time, and one sync for the burst."""

    def test_concurrent_requests_serialize_bw_and_share_one_sync(self):
        trace = os.path.join(self.tmp, "trace")
        os.makedirs(trace)
        rc, o, e = self.cred("unlock", "github", pw=PW)
        self.assertEqual(rc, 0, o + e)
        # Make the cache stale, then fire five finds together with a slow fake bw.
        self.env.update(FAKE_BW_TRACE=trace, FAKE_BW_DELAY="0.3")
        self.proc.terminate(); self.proc.wait(timeout=5)
        self.proc = subprocess.Popen([sys.executable, DAEMON], env=self.env, stdout=self.dlog, stderr=self.dlog)
        sock = os.path.join(self.tmp, "cred.sock")
        for _ in range(100):
            if os.path.exists(sock) and self.cred("status")[0] == 0:
                break
            time.sleep(0.05)
        rc, o, e = self.cred("unlock", "github", pw=PW)
        self.assertEqual(rc, 0, o + e)
        open(os.path.join(trace, "calls.log"), "w").close()
        state_file = None
        procs = [subprocess.Popen([sys.executable, CRED, "find", "git"], env=self.env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for _ in range(5)]
        outs = [p.communicate(timeout=60) for p in procs]
        self.assertTrue(all(p.returncode == 0 for p in procs), outs)
        calls = [l.split() for l in open(os.path.join(trace, "calls.log")) if l.strip()]
        self.assertTrue(calls)
        self.assertEqual(max(int(n) for _, n in calls), 0, calls)   # never two bw at once
        self.assertLessEqual(sum(1 for c, _ in calls if c == "sync"), 1, calls)

