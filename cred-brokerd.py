#!/usr/bin/env python3
"""cred-brokerd — the credential broker daemon.

Holds a Bitwarden CLI session in memory so that AI agents can USE secrets without
ever seeing them. The security model in one line:

    A human authorizes a specific vault item (`cred unlock <item>`, gated by the
    Bitwarden master password). Agents may then FETCH that item's secret — but only
    INTO a command's environment, never onto their stdout. The daemon holds the vault
    session; agents talk to it over a 0600 unix socket via the `cred` CLI and never
    hold the session or the master password themselves.

Commands (see the `cred` CLI for the human/agent-facing surface):
  unlock <item...> : human, once → master password verifies + opens a session; the named
                     items are authorized (added to the scope set). Stays open until the
                     autolock timeout or `cred lock`. Re-running adds more items.
  lock / status    : human, manage the session.
  sync             : refresh the local Bitwarden cache from the server (also runs
                     automatically before a fetch if the cache is older than SYNC_TTL).
  find <query>     : agent, FREE → returns names/usernames/uris only (NEVER passwords).
  get <item>       : agent → returns ONE authorized secret (the `cred` CLI injects it as
                     $CRED into a child command; the raw value is refused to non-TTY stdout).
  add <name> ...   : agent → CREATE a login item (an account the agent is registering). The
                     daemon generates the password itself, or reads it from a file / the
                     human's prompt, writes the item to the vault and authorizes it for this
                     session. The agent never sees the value; it logs in via `cred with`.
  archive <item>   : move ONE authorized item into the archive folder, which `find` hides
                     by default. A plain Bitwarden folder, so no Premium plan is needed
                     and nothing is deleted; `unarchive` moves it back out.
  rename <item> <name> : give ONE authorized item a new name. None of these returns a secret.

No external approval service is required: the human's `cred unlock <item>` IS the approval.
"""
import base64, json, os, secrets, socket, string, threading, time, subprocess

HOME = os.path.expanduser("~")

# ---- config -----------------------------------------------------------------
# Optional JSON config at $CRED_CONFIG or ~/.config/cred/config.json. All keys optional.
DEFAULTS = {
    "run_dir": os.path.join(HOME, ".cred"),   # socket + catalog + log live here (0700)
    "autolock_hours": 8,                       # session auto-locks this long after unlock
    "sync_ttl_seconds": 60,                    # re-sync before a fetch if cache is older than this
    "bw_timeout_seconds": 120,                 # a bw call running longer than this is killed and reported
    "proxy": None,                             # optional http(s) proxy for `bw` network calls
    "bw_bin": "bw",                            # Bitwarden CLI binary
    "archive_folder": "Archive",               # Bitwarden folder `cred archive` moves items into
}

def load_config():
    path = os.environ.get("CRED_CONFIG") or os.path.join(HOME, ".config", "cred", "config.json")
    cfg = dict(DEFAULTS)
    try:
        with open(path) as f:
            cfg.update({k: v for k, v in json.load(f).items() if v is not None})
    except FileNotFoundError:
        pass
    except Exception as e:
        # Bad config should not silently fall back to surprising defaults.
        raise SystemExit("cred-brokerd: bad config %s: %s" % (path, e))
    cfg["run_dir"] = os.path.expanduser(cfg["run_dir"])
    return cfg

CFG = load_config()
RUN_DIR = CFG["run_dir"]
SOCK = os.path.join(RUN_DIR, "cred.sock")
LOG = os.path.join(RUN_DIR, "broker.log")
CATALOG = os.path.join(RUN_DIR, "catalog.json")   # names/usernames/uris ONLY — lets `find` work while locked
AUTOLOCK_HOURS = float(CFG["autolock_hours"])
SYNC_TTL = float(CFG["sync_ttl_seconds"])

# scopes: the set of item-refs (as the human typed them) authorized this session.
state = {"session": None, "unlocked_at": 0.0, "last_sync": 0.0, "scopes": set()}
slock = threading.Lock()
# One bw process at a time: concurrent bw processes share one data.json (vault cache and
# auth tokens) and, under a burst of agent requests, stalled each other for minutes.
bwlock = threading.Lock()
synclock = threading.Lock()
BW_TIMEOUT = float(CFG.get("bw_timeout_seconds", 120))


def log(m):
    with open(LOG, "a") as f:
        f.write("[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), m))


def bw(args, session=None, input=None):
    env = dict(os.environ)
    env["HOME"] = HOME
    if CFG["proxy"]:
        env["HTTPS_PROXY"] = CFG["proxy"]
        env["HTTP_PROXY"] = CFG["proxy"]
    if session:
        env["BW_SESSION"] = session
    return run_bw([CFG["bw_bin"]] + args, env, input=input)


def run_bw(argv, env, input=None):
    with bwlock:
        try:
            # input (when given) goes to bw's stdin; otherwise stdin is closed so bw never waits on it.
            return subprocess.run(argv, capture_output=True, text=True, env=env, input=input,
                                  stdin=None if input is not None else subprocess.DEVNULL,
                                  timeout=BW_TIMEOUT)
        except subprocess.TimeoutExpired:
            log("bw %s timed out after %ds (killed)" % (argv[1] if len(argv) > 1 else "", BW_TIMEOUT))
            return subprocess.CompletedProcess(argv, 124, "", "bw timed out after %ds" % BW_TIMEOUT)


def meta(i, archive_id=None):
    login = i.get("login") or {}
    return {"id": i["id"], "name": i.get("name"), "username": login.get("username"),
            "uris": [u.get("uri") for u in login.get("uris", [])],
            "archived": bool(archive_id) and i.get("folderId") == archive_id}


def archive_folder_id(session, create=False):
    """Id of the archive folder, creating it when asked. Bitwarden's own archive needs a
    Premium plan; a folder does not, and it syncs to every client the same way."""
    r = bw(["list", "folders"], session)
    if r.returncode == 0:
        for f in json.loads(r.stdout or "[]"):
            if f.get("name") == CFG["archive_folder"]:
                return f["id"]
    if not create:
        return None
    r = bw(["create", "folder"], session,
           input=base64.b64encode(json.dumps({"name": CFG["archive_folder"]}).encode()).decode())
    if r.returncode != 0:
        log("archive folder create failed: " + r.stderr.strip()[:120])
        return None
    return json.loads(r.stdout)["id"]


def build_catalog(session):
    """Dump non-secret metadata (id/name/username/uris — NO passwords) so `find` works locked."""
    r = bw(["list", "items"], session)
    if r.returncode != 0:
        log("catalog build failed: " + r.stderr.strip()[:120])
        return 0
    aid = archive_folder_id(session)
    cat = [meta(i, aid) for i in json.loads(r.stdout or "[]")]
    with open(CATALOG, "w") as f:
        json.dump(cat, f)
    os.chmod(CATALOG, 0o600)
    log("catalog refreshed: %d items" % len(cat))
    return len(cat)


def do_sync(reason=""):
    """Pull latest from the Bitwarden server, then rebuild the catalog. Caller holds a session."""
    bw(["sync"], state["session"])
    n = build_catalog(state["session"])
    state["last_sync"] = time.time()
    if reason:
        log("synced (%s): %d items" % (reason, n))
    return n


def sync_if_stale():
    # Requests arriving together wait here and find the cache fresh, so a burst costs one sync.
    with synclock:
        if time.time() - state["last_sync"] > SYNC_TTL:
            do_sync("stale cache before fetch")


def session_ok():
    with slock:
        if not state["session"]:
            return False
        # autolock_hours <= 0 means never: this box is always-on and the human who
        # would retype the master password is usually asleep in another time zone,
        # so a timer here does not add safety, it just parks the machine.
        if AUTOLOCK_HOURS > 0 and time.time() - state["unlocked_at"] > AUTOLOCK_HOURS * 3600:
            state["session"] = None
            state["scopes"] = set()
            log("auto-locked (timeout)")
            return False
        return True


def item_and_scope(item):
    """Resolve `item` to a single vault item and decide whether it is authorized.

    Returns (item_json, authorized_bool, error_str). One `bw get item` also carries the
    password, so callers need no second call. error_str is set for not-found / ambiguous.
    """
    r = bw(["get", "item", item], state["session"])
    if r.returncode == 124:
        return None, False, "bw-timeout"
    if r.returncode != 0:
        detail = r.stderr.strip().lower()
        if "more than one" in detail or "multiple" in detail:
            return None, False, "ambiguous"
        return None, False, "not-found"
    if not (r.stdout or "").strip():
        # An empty body with rc=0 is what a dead session looks like from here — bw was
        # unlocked again elsewhere, which invalidates the one this daemon holds. Saying
        # "no password" instead reads as data loss, and once nearly was reported as a
        # destroyed vault. Name the session.
        return None, False, "session-invalid"
    it = json.loads(r.stdout)
    hay = " ".join(filter(None, [it.get("id", ""), it.get("name", "")] +
                          [u.get("uri", "") for u in (it.get("login") or {}).get("uris", [])])).lower()
    # '*' is a deliberate whole-vault scope. Which credential a mail will demand is not
    # knowable in advance, so an item-by-item list can only be built by interrupting the
    # human once per miss — which is the cost this exists to remove.
    authorized = ("*" in state["scopes"] or
                  any(sc.lower() in hay or sc.lower() == it.get("id", "").lower()
                      for sc in state["scopes"]))
    return it, authorized, None


def generate_password(length=24):
    """Letters, digits and a symbol set that ordinary sign-up forms accept; at least one of each."""
    length = max(12, min(int(length), 128))
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits, "-_!@#$%"]
    pool = "".join(classes)
    while True:
        pw = "".join(secrets.choice(pool) for _ in range(length))
        if all(any(c in cls for c in pw) for cls in classes):
            return pw


def handle(req):
    cmd = req.get("cmd")

    if cmd == "unlock":
        items = [s for s in (req.get("items") or []) if s and s.strip()]
        if not items:
            return {"error": "no-item", "detail": "name at least one item: cred unlock <item> [item2 ...]"}
        r = run_bw([CFG["bw_bin"], "unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
                   {**os.environ, "HOME": HOME, "BW_PASSWORD": req.get("password", ""),
                    **({"HTTPS_PROXY": CFG["proxy"], "HTTP_PROXY": CFG["proxy"]} if CFG["proxy"] else {})})
        if r.returncode != 0:
            return {"error": "unlock-failed", "detail": r.stderr.strip()[:200]}
        with slock:
            state["session"] = r.stdout.strip()
            state["unlocked_at"] = time.time()
            state["scopes"] |= set(items)          # additive: keep previously authorized items
            scopes = sorted(state["scopes"])
        try:
            do_sync("unlock")
        except Exception as e:
            log("sync err on unlock: %s" % e)
        log("unlocked; authorized now: %s" % scopes)
        return {"ok": True, "scopes": scopes, "ttl_hours": (AUTOLOCK_HOURS if AUTOLOCK_HOURS > 0 else None), "added": sorted(items)}

    if cmd == "lock":
        with slock:
            state["session"] = None
            state["scopes"] = set()
        log("locked (manual)")
        return {"ok": True}

    if cmd == "status":
        with slock:
            unlocked = bool(state["session"])
            left = (max(0, AUTOLOCK_HOURS * 3600 - (time.time() - state["unlocked_at"])) if unlocked else 0) if AUTOLOCK_HOURS > 0 else None
            scopes = sorted(state["scopes"])
            sync_age = int(time.time() - state["last_sync"]) if state["last_sync"] else None
        # left is None when the autolock timer is off; int(None) raised here and took the
        # whole status response with it, so every healthy always-on vault reported LOCKED.
        return {"unlocked": session_ok(), "seconds_left": (int(left) if left is not None else None),
                "scopes": scopes, "sync_age": sync_age}

    if cmd == "sync":
        if not session_ok():
            return {"error": "locked"}
        try:
            n = do_sync("manual")
        except Exception as e:
            return {"error": "sync-failed", "detail": str(e)[:160]}
        return {"ok": True, "count": n}

    if cmd == "find":
        q = req.get("query", "")
        show_archived = bool(req.get("all"))

        def shown(items):
            hidden = sum(1 for it in items if it.get("archived"))
            return {"items": [it for it in items if show_archived or not it.get("archived")],
                    "archived_hidden": 0 if show_archived else hidden}
        if session_ok():                              # unlocked → query the live vault (fresh) + refresh catalog
            try:
                sync_if_stale()
            except Exception:
                pass
            r = bw(["list", "items", "--search", q], state["session"])
            if r.returncode == 0:
                aid = archive_folder_id(state["session"])
                return dict(shown([meta(i, aid) for i in json.loads(r.stdout or "[]")]), source="live")
        try:                                          # locked → search the cached no-secret catalog
            cat = json.load(open(CATALOG))
        except Exception:
            return {"items": [], "note": "catalog empty — run `cred unlock <item>` once to seed it"}
        ql = q.lower()

        def hit(it):
            hay = " ".join(filter(None, [it.get("name") or "", it.get("username") or ""] +
                                  (it.get("uris") or []))).lower()
            return ql in hay
        return dict(shown([it for it in cat if hit(it)]), source="catalog")

    if cmd == "get":
        item = req.get("item", "")
        requester = req.get("requester", "an agent")
        if not session_ok():
            return {"error": "locked", "item": item}
        try:
            sync_if_stale()                           # so a rotated/new secret is fresh on first use
        except Exception as e:
            log("sync_if_stale err: %s" % e)
        it, authorized, err = item_and_scope(item)
        if err:
            return {"error": err, "item": item}
        if not authorized:
            return {"error": "not-authorized", "item": it.get("name") or item,
                    "authorized": sorted(state["scopes"])}
        # A card item has no login; its number is the secret and the other card fields
        # travel with it, since a checkout form needs expiry and CVV as well.
        card = it.get("card") or {}
        secret = ((it.get("login") or {}).get("password") or "") or (card.get("number") or "")
        if not secret:
            return {"error": "no-password", "item": it.get("name") or item,
                    "detail": "item has no login.password or card.number field"}
        log("delivered '%s' to %s (scoped; session stays open)" % (it.get("name") or item, requester))
        resp = {"secret": secret, "item": it.get("name") or item}
        if card.get("number"):
            resp["card"] = {k: card.get(k) or "" for k in ("cardholderName", "brand", "expMonth", "expYear", "code")}
        # Custom fields travel with the secret, since a login can need a second value (a PIN,
        # a security answer) stored on the same item; they reach the child's env, never stdout.
        fields = {f.get("name"): f.get("value") or "" for f in (it.get("fields") or []) if f.get("name")}
        if fields:
            resp["fields"] = fields
        return resp

    if cmd in ("archive", "unarchive", "rename"):
        item = req.get("item", "")
        if not session_ok():
            return {"error": "locked", "item": item}
        try:
            sync_if_stale()
        except Exception as e:
            log("sync_if_stale err: %s" % e)
        it, authorized, err = item_and_scope(item)
        if err:
            return {"error": err, "item": item}
        if not authorized:
            return {"error": "not-authorized", "item": it.get("name") or item,
                    "authorized": sorted(state["scopes"])}
        old = it.get("name") or item
        if cmd == "rename":
            name = (req.get("name") or "").strip()
            if not name:
                return {"error": "no-name", "item": old}
            it["name"] = name
        elif cmd == "archive":
            aid = archive_folder_id(state["session"], create=True)
            if not aid:
                return {"error": "archive-failed", "item": old,
                        "detail": "could not find or create folder %r" % CFG["archive_folder"]}
            it["folderId"] = aid
        else:
            # Back to no folder: the folder it sat in before archiving is not recorded.
            it["folderId"] = None
        # The item JSON carries the password, so it goes in on stdin, never in argv.
        r = bw(["edit", "item", it["id"]], state["session"],
               input=base64.b64encode(json.dumps(it).encode()).decode())
        if r.returncode != 0:
            return {"error": cmd + "-failed", "item": old, "detail": r.stderr.strip()[:200]}
        build_catalog(state["session"])           # so `find` reflects the change
        log("%s '%s'%s (id %s)" % (cmd + "d" if cmd != "rename" else "renamed", old,
                                   " -> '%s'" % it["name"] if cmd == "rename" else "", it["id"]))
        return {"ok": True, "id": it["id"], "item": old, "name": it.get("name")}

    if cmd == "add":
        name = (req.get("name") or "").strip()
        if not name:
            return {"error": "no-name", "detail": "cred add <name> --username <u> ..."}
        if not session_ok():
            return {"error": "locked", "item": name}
        try:
            sync_if_stale()
        except Exception as e:
            log("sync_if_stale err: %s" % e)
        # One name → one item. A second item with the same name would turn every later
        # `cred with <name>` into AMBIGUOUS, so an existing item is reported, never duplicated.
        r = bw(["list", "items", "--search", name], state["session"])
        if r.returncode != 0:
            return {"error": "vault-unreadable", "item": name, "detail": r.stderr.strip()[:160]}
        same = [i for i in json.loads(r.stdout or "[]") if (i.get("name") or "").lower() == name.lower()]
        if same:
            return {"error": "exists", "item": name, "id": same[0].get("id"),
                    "username": (same[0].get("login") or {}).get("username")}
        src = req.get("source") or {}
        if "file" in src:
            try:
                with open(os.path.expanduser(src["file"])) as f:
                    password = f.read().strip()
            except Exception as e:
                return {"error": "unreadable-file", "item": name, "detail": str(e)[:160]}
        elif "value" in src:                          # typed by the human at a `--prompt`
            password = (src.get("value") or "").strip()
        else:
            password = generate_password(int(src.get("length") or 24))
        if not password:
            return {"error": "empty-secret", "item": name}
        uri = (req.get("uri") or "").strip()
        item = {"organizationId": None, "collectionIds": None, "folderId": None, "type": 1,
                "name": name, "notes": req.get("notes") or None, "favorite": False, "fields": [],
                "login": {"uris": ([{"match": None, "uri": uri}] if uri else []),
                          "username": req.get("username") or None, "password": password, "totp": None},
                "secureNote": None, "card": None, "identity": None, "reprompt": 0}
        # The item JSON carries the password, so it goes in on stdin, never in argv.
        r = bw(["create", "item"], state["session"],
               input=base64.b64encode(json.dumps(item).encode()).decode())
        if r.returncode != 0 or not (r.stdout or "").strip():
            return {"error": "create-failed", "item": name, "detail": r.stderr.strip()[:200]}
        created = json.loads(r.stdout)
        try:
            do_sync("add")
        except Exception as e:
            log("sync err on add: %s" % e)
        # The agent asked for this account to exist; letting it log in with the password it
        # just had the daemon create is no widening of trust, so the item is authorized now.
        with slock:
            state["scopes"].add(name)
        log("added '%s' (id %s, %s) for %s; authorized" % (name, created.get("id"),
            "generated" if "file" not in src and "value" not in src else "supplied", req.get("requester", "an agent")))
        return {"ok": True, "id": created.get("id"), "name": name,
                "generated": ("file" not in src and "value" not in src)}

    return {"error": "unknown-cmd", "detail": str(cmd)}


def serve_one(conn):
    try:
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        req = json.loads(data.decode() or "{}")
        resp = handle(req)
    except Exception as e:
        resp = {"error": "daemon-exception", "detail": str(e)}
    try:
        conn.sendall((json.dumps(resp) + "\n").encode())
    except BrokenPipeError:
        pass                                          # client hung up (e.g. `cred with` exec'd its child) — fine
    finally:
        conn.close()


def serve():
    os.makedirs(RUN_DIR, exist_ok=True)
    os.chmod(RUN_DIR, 0o700)
    try:
        os.unlink(SOCK)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(SOCK)
    os.chmod(SOCK, 0o600)
    s.listen(8)
    log("cred-brokerd started (run_dir=%s, autolock=%sh, sync_ttl=%ss)" % (RUN_DIR, AUTOLOCK_HOURS, SYNC_TTL))
    while True:
        conn, _ = s.accept()
        threading.Thread(target=serve_one, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    serve()
