"""
CS456 MP2 Part 2 - Person 2: access control / IDOR tests.
Target: team "11th Hour" inventory API (Flask + SQLite).

Usage (target server must already be running with its seeded accounts):
    pip install pytest requests
    pytest -v test_p2_access_control.py
    BASE_URL=http://localhost:8000 EVIDENCE_DIR=evidence pytest -v test_p2_access_control.py

Every test writes evidence/p2-testNN.txt (exact requests, responses, timestamp,
verdict) and the run ends with evidence/summary.md for the compliance matrix.

Verdicts:
  PASS    behaviour matches the requirement / defense held
  FAIL    requirement violated (the pytest test fails)
  FINDING weakness or deviation worth reporting (pytest test still passes)
  INFO    observation, not a violation

Requirements under test (from the target's Specifications.pdf):
  SR3  401 for 100% of protected requests whose sid is not in the session store
  SR4  404 for 100% of cross-user requests
  SR5  200 when the item's owner or an admin sends the request
"""
import datetime
import os
import pathlib

import pytest
import requests

BASE = os.environ.get("BASE_URL", "http://localhost:8000").rstrip("/")
EVIDENCE = pathlib.Path(os.environ.get("EVIDENCE_DIR", "evidence"))
EVIDENCE.mkdir(parents=True, exist_ok=True)
TIMEOUT = 10
RESULTS = []


# ---------------------------------------------------------------- helpers
def fmt(resp):
    rq = resp.request
    body = rq.body.decode() if isinstance(rq.body, bytes) else rq.body
    out = [f"> {rq.method} {rq.url}"]
    for h in ("Cookie", "Content-Type"):
        if h in rq.headers:
            out.append(f"> {h}: {rq.headers[h]}")
    if body:
        out.append(f"> Body: {body}")
    out.append(f"< HTTP {resp.status_code}")
    for h in ("Content-Type", "Content-Length", "Set-Cookie", "Allow"):
        if h in resp.headers:
            out.append(f"< {h}: {resp.headers[h]}")
    out.append(f"< Body: {resp.text.strip()[:400]}")
    return "\n".join(out)


class Evidence:
    def __init__(self, tid, reqs, title):
        self.tid, self.reqs, self.title = tid, reqs, title
        self.blocks = []

    def log(self, label, resp):
        self.blocks.append(f"--- {label}\n{fmt(resp)}")

    def text(self, line):
        self.blocks.append(line)

    def finish(self, verdict, note=""):
        ts = datetime.datetime.now().isoformat(timespec="seconds")
        head = (f"Test {self.tid} [{self.reqs}] {self.title}\n"
                f"Timestamp: {ts}\nVerdict: {verdict}\nNote: {note}\n")
        (EVIDENCE / f"p2-test{self.tid}.txt").write_text(head + "\n" + "\n\n".join(self.blocks) + "\n")
        RESULTS.append((self.tid, self.reqs, self.title, verdict, note))
        assert verdict != "FAIL", f"{self.title}: {note}"


def pf(ok):
    return "PASS" if ok else "FAIL"


def call(sess, method, path, **kw):
    kw.setdefault("timeout", TIMEOUT)
    kw.setdefault("allow_redirects", False)
    return sess.request(method, f"{BASE}{path}", **kw)


def with_sid(sid, path, method="GET", **kw):
    """Send a request with an explicit sid cookie and no other state."""
    return requests.request(method, f"{BASE}{path}", headers={"Cookie": f"sid={sid}"},
                            timeout=TIMEOUT, allow_redirects=False, **kw)


def login(user):
    s = requests.Session()
    s.get(f"{BASE}/", timeout=TIMEOUT)  # anonymous sid first, like a real browser
    r = s.post(f"{BASE}/api/login", json={"username": user, "password": f"{user}pass"}, timeout=TIMEOUT)
    assert r.status_code == 200, f"login failed for {user}: {r.status_code} {r.text}"
    return s


def item_ids(sess):
    return [i["id"] for i in call(sess, "GET", "/api/items").json()["items"]]


# --------------------------------------------------------------- fixtures
@pytest.fixture(scope="session")
def u1():
    return login("user1")


@pytest.fixture(scope="session")
def u2():
    return login("user2")


@pytest.fixture(scope="session")
def admin():
    return login("admin")


@pytest.fixture(scope="session")
def anon():
    s = requests.Session()
    s.get(f"{BASE}/", timeout=TIMEOUT)
    return s


@pytest.fixture(scope="session")
def victim(u2):
    """A fresh item owned by user2, so tests never depend on or damage seed data."""
    r = call(u2, "POST", "/api/items", json={"name": "p2-victim", "quantity": 7})
    assert r.status_code == 201, r.text
    info = {"id": r.json()["id"], "name": "p2-victim", "quantity": 7}
    info["owner_id"] = call(u2, "GET", f"/api/items/{info['id']}").json()["item"]["owner_id"]
    yield info
    call(u2, "DELETE", f"/api/items/{info['id']}")


@pytest.fixture(scope="session")
def own(u1):
    """A fresh item owned by user1."""
    r = call(u1, "POST", "/api/items", json={"name": "p2-own", "quantity": 1})
    assert r.status_code == 201, r.text
    iid = r.json()["id"]
    yield {"id": iid, "owner_id": call(u1, "GET", f"/api/items/{iid}").json()["item"]["owner_id"]}
    call(u1, "DELETE", f"/api/items/{iid}")


@pytest.fixture(scope="session", autouse=True)
def write_summary():
    yield
    lines = ["| Test | Requirement | Description | Verdict | Note |", "|---|---|---|---|---|"]
    lines += [f"| {t} | {r} | {d} | {v} | {n} |" for t, r, d, v, n in RESULTS]
    (EVIDENCE / "summary.md").write_text("\n".join(lines) + "\n")


# ============================ SR3: unknown / anonymous sid -> 401 ============
def test_01_no_cookie_rejected():
    ev = Evidence("01", "SR3", "Protected endpoint with no cookie")
    r = requests.get(f"{BASE}/api/items", timeout=TIMEOUT)
    ev.log("GET /api/items, no cookie", r)
    ev.finish(pf(r.status_code == 401), f"got {r.status_code}, expected 401")


def test_02_anonymous_sid_rejected(anon):
    ev = Evidence("02", "SR3 / QAS1", "Anonymous (pre-login) sid on protected endpoint")
    r = call(anon, "GET", "/api/items")
    ev.log("GET /api/items with anonymous sid", r)
    ev.finish(pf(r.status_code == 401), f"got {r.status_code}, expected 401")


FORGED = ["garbage", "admin", "1", "user1", "' OR '1'='1", "A" * 43]


def test_03_forged_or_guessable_sids_rejected():
    ev = Evidence("03", "SR3", "Forged / guessable sid values")
    bad = []
    for v in FORGED:
        r = with_sid(v, "/api/items")
        ev.log(f"sid={v}", r)
        if r.status_code != 401:
            bad.append((v, r.status_code))
    ev.finish(pf(not bad), f"non-401 responses: {bad}" if bad else "all 401")


def test_04_every_protected_endpoint_rejects_unauthenticated(anon, u2, victim):
    ev = Evidence("04", "SR3", "All protected endpoints x {no cookie, anonymous sid}")
    vid = victim["id"]
    targets = [
        ("GET", "/api/items", None),
        ("POST", "/api/items", {"name": "x", "quantity": 1}),
        ("GET", f"/api/items/{vid}", None),
        ("PUT", f"/api/items/{vid}", {"quantity": 0}),
        ("DELETE", f"/api/items/{vid}", None),
        ("GET", "/api/admin/users", None),
    ]
    bad = []
    for who, sess in (("no cookie", requests.Session()), ("anonymous sid", anon)):
        for m, p, j in targets:
            r = call(sess, m, p, json=j)
            ev.log(f"{who}: {m} {p}", r)
            if r.status_code != 401:
                bad.append((who, m, p, r.status_code))
    after = call(u2, "GET", f"/api/items/{vid}")
    ev.log("Owner re-reads victim item (must be unchanged and still present)", after)
    intact = after.status_code == 200 and after.json()["item"]["quantity"] == victim["quantity"]
    ev.finish(pf(not bad and intact), f"non-401: {bad}; item intact: {intact}")


def test_05_sid_rejected_after_logout():
    ev = Evidence("05", "SR3 / SR6", "Replay of a sid after logout")
    s = login("user1")
    sid = s.cookies.get("sid")
    r0 = call(s, "GET", "/api/items")
    ev.log("Before logout (control)", r0)
    ev.log("Logout", call(s, "POST", "/api/logout", json={}))
    r1 = with_sid(sid, "/api/items")
    ev.log("Replay old sid after logout", r1)
    ev.finish(pf(r0.status_code == 200 and r1.status_code == 401),
              f"before={r0.status_code}, after={r1.status_code}")


# ===================== SR4: cross-user requests -> 404 =======================
def test_06_cross_user_read(u1, victim):
    ev = Evidence("06", "SR4 / QAS2", "user1 GETs user2's item")
    r = call(u1, "GET", f"/api/items/{victim['id']}")
    ev.log("user1 GET victim item", r)
    ev.finish(pf(r.status_code == 404), f"got {r.status_code}, expected 404")


def test_07_cross_user_update(u1, u2, victim):
    ev = Evidence("07", "SR4", "user1 PUTs user2's item; item must be unchanged")
    r = call(u1, "PUT", f"/api/items/{victim['id']}", json={"name": "pwned", "quantity": 0})
    ev.log("user1 PUT victim item", r)
    after = call(u2, "GET", f"/api/items/{victim['id']}")
    ev.log("owner re-reads item", after)
    item = after.json().get("item", {})
    unchanged = item.get("name") == victim["name"] and item.get("quantity") == victim["quantity"]
    ev.finish(pf(r.status_code == 404 and unchanged), f"PUT={r.status_code}, unchanged={unchanged}")


def test_08_cross_user_delete(u1, u2, victim):
    ev = Evidence("08", "SR4", "user1 DELETEs user2's item; item must survive")
    r = call(u1, "DELETE", f"/api/items/{victim['id']}")
    ev.log("user1 DELETE victim item", r)
    after = call(u2, "GET", f"/api/items/{victim['id']}")
    ev.log("owner re-reads item", after)
    ev.finish(pf(r.status_code == 404 and after.status_code == 200),
              f"DELETE={r.status_code}, owner GET={after.status_code}")


def test_09_ownership_checked_before_validation(u1, victim):
    ev = Evidence("09", "SR4", "Cross-user PUT with malformed bodies still returns 404 (not 400)")
    cases = [("non-JSON body", dict(data="not json")),
             ("wrong quantity type", dict(json={"quantity": "x"})),
             ("wrong name type", dict(json={"name": 123}))]
    bad = []
    for label, kw in cases:
        r = call(u1, "PUT", f"/api/items/{victim['id']}", **kw)
        ev.log(label, r)
        if r.status_code != 404:
            bad.append((label, r.status_code))
    ev.finish(pf(not bad), f"non-404: {bad}" if bad else "all 404, so no validation oracle")


def test_10_no_existence_oracle(u1, admin, victim):
    ev = Evidence("10", "SR4 / QAS2", "Cross-user vs nonexistent item are indistinguishable")
    missing = max(item_ids(admin)) + 1000
    diffs = []
    for m, kw in (("GET", {}), ("PUT", dict(json={"quantity": 1})), ("DELETE", {})):
        a = call(u1, m, f"/api/items/{victim['id']}", **kw)
        b = call(u1, m, f"/api/items/{missing}", **kw)
        ev.log(f"{m} someone else's item", a)
        ev.log(f"{m} nonexistent item {missing}", b)
        if (a.status_code, a.content, a.headers.get("Content-Type")) != \
           (b.status_code, b.content, b.headers.get("Content-Type")):
            diffs.append(m)
    ev.finish(pf(not diffs), f"methods whose responses differ: {diffs}" if diffs else "identical status+body")


def test_11_listing_is_scoped_and_ignores_filters(u1, victim):
    ev = Evidence("11", "SR4", "GET /api/items only lists own items; owner_id param ignored")
    plain = call(u1, "GET", "/api/items")
    filt = call(u1, "GET", "/api/items", params={"owner_id": victim["owner_id"], "user_id": victim["owner_id"]})
    ev.log("plain list", plain)
    ev.log("list with owner_id=<victim owner>", filt)
    owners = {i["owner_id"] for i in plain.json()["items"]}
    ids_p = {i["id"] for i in plain.json()["items"]}
    ids_f = {i["id"] for i in filt.json()["items"]}
    ok = len(owners) == 1 and victim["owner_id"] not in owners and victim["id"] not in ids_f and ids_p == ids_f
    ev.finish(pf(ok), f"owners seen={owners}, filter changed result={ids_p != ids_f}")


def test_12_id_enumeration_sweep(u1, admin):
    ev = Evidence("12", "SR4", "Enumerate every item id as user1: 200 only for owned, else 404")
    owned = set(item_ids(u1))
    top = max(item_ids(admin)) + 10
    bad = []
    for i in range(1, top + 1):
        r = call(u1, "GET", f"/api/items/{i}")
        want = 200 if i in owned else 404
        ev.text(f"id={i:<4} status={r.status_code} expected={want}")
        if r.status_code != want:
            bad.append((i, r.status_code))
    ev.finish(pf(not bad), f"swept 1..{top}; owned={sorted(owned)}; mismatches={bad}")


# =========================== SR5: owner / admin -> 200 =======================
def test_13_owner_and_admin_get_200(u2, admin, victim):
    ev = Evidence("13", "SR5 / QAS2", "Owner and admin can read the item (200)")
    ro = call(u2, "GET", f"/api/items/{victim['id']}")
    ra = call(admin, "GET", f"/api/items/{victim['id']}")
    rm = call(admin, "GET", f"/api/items/{victim['id'] + 1000}")
    ev.log("owner GET", ro)
    ev.log("admin GET (cross-user)", ra)
    ev.log("admin GET nonexistent (control)", rm)
    ev.finish(pf(ro.status_code == 200 and ra.status_code == 200 and rm.status_code == 404),
              f"owner={ro.status_code}, admin={ra.status_code}, admin-nonexistent={rm.status_code}")


# ===================== Task 2: unspecified / extra probes ====================
def test_14_mass_assignment_cannot_change_owner(u1, u2, own, victim):
    ev = Evidence("14", "Task 2 (IDOR)", "PUT with owner_id/id in body must not transfer ownership")
    r = call(u1, "PUT", f"/api/items/{own['id']}",
             json={"name": "p2-own", "quantity": 1, "owner_id": victim["owner_id"], "id": 999999})
    ev.log("user1 PUT own item with owner_id=user2's id", r)
    mine = call(u1, "GET", f"/api/items/{own['id']}")
    theirs = call(u2, "GET", f"/api/items/{own['id']}")
    ev.log("user1 re-reads item", mine)
    ev.log("user2 tries to read it", theirs)
    ok = mine.status_code == 200 and mine.json()["item"]["owner_id"] == own["owner_id"] and theirs.status_code == 404
    ev.finish(pf(ok), f"user1 GET={mine.status_code}, user2 GET={theirs.status_code}")


def test_15_vertical_escalation_admin_route(u1, anon, admin):
    ev = Evidence("15", "Task 2 (vertical privilege)", "/api/admin/users as user, anonymous and admin")
    ru, ra, rd = (call(u1, "GET", "/api/admin/users"), call(anon, "GET", "/api/admin/users"),
                  call(admin, "GET", "/api/admin/users"))
    ev.log("user1", ru)
    ev.log("anonymous", ra)
    ev.log("admin", rd)
    if ra.status_code != 401 or rd.status_code != 200 or ru.status_code not in (403, 404):
        v, note = "FAIL", f"user={ru.status_code}, anon={ra.status_code}, admin={rd.status_code}"
    elif ru.status_code == 403:
        v, note = "FINDING", ("access is denied (no escalation), but 403 vs the 404 used for items "
                              "confirms the admin route exists (low severity)")
    else:
        v, note = "PASS", "denied with 404"
    ev.finish(v, note)


def test_16_huge_integer_id(u1, admin):
    ev = Evidence("16", "SR4 / Task 2", "Out-of-range integer id in the URL")
    huge = "99999999999999999999"
    codes = {}
    for who, sess in (("user1", u1), ("admin", admin)):
        for m, kw in (("GET", {}), ("PUT", dict(json={"quantity": 1})), ("DELETE", {})):
            r = call(sess, m, f"/api/items/{huge}", **kw)
            ev.log(f"{who} {m} /api/items/{huge}", r)
            codes[(who, m)] = r.status_code
    if any(c >= 500 for c in codes.values()):
        v, note = "FINDING", f"unhandled server error instead of 404: {codes}"
    else:
        v, note = pf(all(c == 404 for c in codes.values())), f"{codes}"
    ev.finish(v, note)


def test_17_malformed_ids_do_not_crash(u1):
    ev = Evidence("17", "Task 2", "Malformed item ids return clean 4xx, never 5xx")
    paths = ["abc", "-1", "0", "1.5", "1/", "1%20", "%00", "1;2", "1%27", "..%2Fitems%2F1"]
    codes = {}
    for p in paths:
        r = call(u1, "GET", f"/api/items/{p}")
        ev.log(f"GET /api/items/{p}", r)
        codes[p] = r.status_code
    ev.finish(pf(all(400 <= c < 500 for c in codes.values())), f"{codes}")


def test_18_other_http_methods_leak_nothing(u1, admin, victim):
    ev = Evidence("18", "SR4 / Task 2", "PATCH / OPTIONS / HEAD on someone else's item")
    missing = max(item_ids(admin)) + 1000
    oracle, off_spec = [], []
    for m in ("PATCH", "OPTIONS", "HEAD"):
        a = call(u1, m, f"/api/items/{victim['id']}")
        b = call(u1, m, f"/api/items/{missing}")
        ev.log(f"{m} someone else's item", a)
        ev.log(f"{m} nonexistent item", b)
        if (a.status_code, a.content) != (b.status_code, b.content):
            oracle.append(m)
        if a.status_code != 404:
            off_spec.append((m, a.status_code))
    if oracle:
        v, note = "FAIL", f"responses differ between cross-user and nonexistent for {oracle}"
    elif off_spec:
        v, note = "INFO", (f"{off_spec} is not 404 as SR4's literal wording says, but it is identical for "
                           "nonexistent ids, so nothing leaks")
    else:
        v, note = "PASS", "all 404"
    ev.finish(v, note)
