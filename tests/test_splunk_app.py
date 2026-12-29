"""Static checks for the Splunk app (no Splunk needed): run  python3 tests/test_splunk_app.py
- conf syntax, cross references (transforms, macros, indexes)
- every EXTRACT regex tested against realistic sample lines (named groups converted to Python syntax)
- dashboard XML is well formed and only uses defined macros."""
import glob
import os, re, sys
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "splunk", "siem_lab")


def parse_conf(path):
    stanzas, cur, pend = {}, None, ""
    for raw in open(path, encoding="utf-8"):
        line = raw.rstrip("\n")
        if pend:
            line = pend + line.lstrip(); pend = ""
        if line.endswith("\\"):
            pend = line[:-1] + " "; continue
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^\[(.+)\]$", s)
        if m:
            cur = m.group(1); stanzas[cur] = {}; continue
        assert cur is not None and "=" in s, f"{path}: bad line: {s}"
        k, v = s.split("=", 1)
        stanzas[cur][k.strip()] = v.strip()
    return stanzas


def rx(p):
    return re.compile(re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", p))


def balanced(s):
    return s.count("(") == s.count(")") and s.count('"') % 2 == 0 and s.count("`") % 2 == 0


props = parse_conf(f"{APP}/default/props.conf")
trans = parse_conf(f"{APP}/default/transforms.conf")
macros = parse_conf(f"{APP}/default/macros.conf")
inputs = parse_conf(f"{APP}/default/inputs.conf")
indexes = parse_conf(f"{APP}/default/indexes.conf")
saved = parse_conf(f"{APP}/default/savedsearches.conf")
parse_conf(f"{APP}/default/app.conf")

# ---- cross references
for st, kv in props.items():
    for k, v in kv.items():
        if k.startswith("TRANSFORMS-"):
            for t in [x.strip() for x in v.split(",")]:
                assert t in trans, f"props {st}: unknown transform {t}"
        if k.startswith("EVAL-"):
            assert balanced(v), f"unbalanced EVAL in {st}: {v}"
for st, kv in inputs.items():
    if "index" in kv:
        assert kv["index"] in indexes, f"input {st}: undefined index {kv['index']}"
for name, kv in saved.items():
    s = kv.get("search", "")
    assert balanced(s), f"saved search '{name}' has unbalanced quotes/parens/backticks"
    for m in re.findall(r"`(\w+)`", s):
        assert m in macros, f"saved search '{name}': undefined macro {m}"
for name, kv in indexes.items():
    if not name.startswith("volume:"):
        assert kv["homePath"].startswith("volume:") and kv["coldPath"].startswith("volume:"), name
print("conf cross-references OK:", len(props), "sourcetypes,", len(saved), "saved searches")

# ---- regex tests against sample events
D = '{"log":"%s\\n","stream":"stderr","time":"2026-12-05T09:00:00.123456789Z"}'
WIN4625 = ("12/05/2026 09:10:00 AM\nLogName=Security\nEventCode=4625\nEventType=0\nComputerName=DC01.siem.lab\n"
           "Message=An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tS-1-5-18\n\tAccount Name:\t\tDC01$\n\tAccount Domain:\t\tSIEM\n\n"
           "Logon Type:\t\t\t3\n\nAccount For Which Logon Failed:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\talice\n\tAccount Domain:\t\tSIEM\n\n"
           "Network Information:\n\tWorkstation Name:\t\n\tSource Network Address:\t10.1.1.100\n\tSource Port:\t\t51234\n")
WIN4720 = ("LogName=Security\nEventCode=4720\nMessage=A user account was created.\n\nSubject:\n\tSecurity ID:\t\tS-1-5-21-1\n\tAccount Name:\t\tAdministrator\n"
           "\n\nNew Account:\n\tSecurity ID:\t\tS-1-5-21-2\n\tAccount Name:\t\tmallory\n")
WIN4740 = ("LogName=Security\nEventCode=4740\nMessage=A user account was locked out.\n\nSubject:\n\tSecurity ID:\t\tSYSTEM\n\tAccount Name:\t\tDC01$\n\tAccount Domain:\t\tSIEM\n\n"
           "Account That Was Locked Out:\n\tSecurity ID:\t\tSIEM\\alice\n\tAccount Name:\t\talice\n\nAdditional Information:\n\tCaller Computer Name:\tDC01\n")
WIN4728 = ("LogName=Security\nEventCode=4728\nMessage=A member was added to a security-enabled global group.\n\nSubject:\n\tSecurity ID:\t\tSIEM\\Administrator\n\tAccount Name:\t\tAdministrator\n\n"
           "Member:\n\tSecurity ID:\t\tSIEM\\bob\n\tAccount Name:\t\tCN=bob,OU=LabUsers,DC=siem,DC=lab\n\nGroup:\n\tSecurity ID:\t\tSIEM\\LabAdmins\n\tGroup Name:\t\tLabAdmins\n\tGroup Domain:\t\tSIEM\n")
WIN5136 = ("LogName=Security\nEventCode=5136\nMessage=A directory service object was modified.\n\nSubject:\n\tSecurity ID:\t\tSIEM\\Administrator\n\tAccount Name:\t\tAdministrator\n\n"
           "Directory Service:\n\tName:\tsiem.lab\nObject:\n\tDN:\tCN=alice,OU=LabUsers,DC=siem,DC=lab\n\tClass:\tuser\nAttribute:\n\tLDAP Display Name:\tdescription\n")
SAMPLES = [
    ("WinEventLog", WIN4740, {"EventCode": "4740", "user": "alice", "caller_computer": "DC01", "win_actor": "DC01$"}),
    ("WinEventLog", WIN4728, {"EventCode": "4728", "win_actor": "Administrator", "member": "CN=bob,OU=LabUsers,DC=siem,DC=lab", "group_name": "LabAdmins"}),
    ("WinEventLog", WIN5136, {"EventCode": "5136", "win_actor": "Administrator", "object_dn": "CN=alice,OU=LabUsers,DC=siem,DC=lab", "attribute": "description"}),
    ("siem:container", D % '2026-12-05T09:00:00Z container-app level=WARN event=login user=alice srcip=10.1.1.100 outcome=failure msg=\\"login attempt\\"',
     {"app_level": "WARN", "event_action": "login", "user": "alice", "srcip": "10.1.1.100", "event_outcome": "failure"}),
    ("siem:linux:auth", "2026-12-05T09:29:01.123456+00:00 siem sshd[1234]: Failed password for invalid user bob from 10.1.1.100 port 5555 ssh2",
     {"user": "bob", "srcip": "10.1.1.100", "auth_method": "password"}),
    ("siem:linux:auth", "2026-12-05T09:30:01.123456+00:00 siem sshd[1235]: Accepted publickey for alice from 10.1.1.51 port 6000 ssh2",
     {"user": "alice", "srcip": "10.1.1.51"}),
    ("siem:linux:auth", "2026-12-05T09:31:00+00:00 siem sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update",
     {"user": "alice", "command": "/usr/bin/apt update"}),
    ("WinEventLog", WIN4625, {"EventCode": "4625", "user": "alice", "win_actor": "DC01$", "srcip": "10.1.1.100", "Logon_Type": "3"}),
    ("WinEventLog", WIN4720, {"EventCode": "4720", "win_actor": "Administrator", "target_user": "mallory"}),
    ("siem:apache:error", "[Fri Dec 05 09:40:01.123456 2026] [php:error] [pid 123] [client 10.1.1.100:5555] PHP Fatal error: boom",
     {"module": "php", "level": "error", "srcip": "10.1.1.100"}),
]
fails = 0
for st, raw, want in SAMPLES:
    got = {}
    for k, v in props[st].items():
        if k.startswith("EXTRACT-"):
            m = rx(v).search(raw)
            if m:
                got.update({a: b for a, b in m.groupdict().items() if b is not None})
    bad = {k: (v, got.get(k)) for k, v in want.items() if got.get(k) != v}
    if bad:
        fails += 1; print("FAIL", st, bad)
assert not fails, f"{fails} extraction test(s) failed"
print(f"regex extractions OK ({len(SAMPLES)} samples)")

# ---- routing regexes
cont_re = rx(trans["siem_route_container_st"]["REGEX"])
pick = lambda sub: next(raw for _st, raw, _w in SAMPLES if sub in raw)
cont_line = pick("container-app")
assert cont_re.search(cont_line)
assert not cont_re.search(D % "slapd starting")

assert "TRANSFORMS-siem_win_route" in props["WinEventLog"] and trans["siem_route_win_index"]["FORMAT"] == "siem_os", "Windows events must be routed to siem_os"
assert "siem-samples" not in open(f"{APP}/default/inputs.conf").read(), "hand-made sample monitors must not be in the repo"
print("transform routing OK")

# ---- data minimization filters
drop_static = rx(trans["siem_drop_static_assets"]["REGEX"]); drop_noise = rx(trans["siem_drop_desktop_noise"]["REGEX"])
for line in ['{"timestamp":"2026-12-05T09:00:00+0000","url":"/DVWA/dvwa/css/main.css","status":200}',
             '{"timestamp":"2026-12-05T09:00:00+0000","url":"/DVWA/dvwa/js/dvwaPage.js?v=2","status":304}',
             '{"url":"/DVWA/dvwa/images/logo.png"}']:
    assert drop_static.search(line), line
for line in ['{"url":"/DVWA/vulnerabilities/sqli/?id=1%27+or+1%3D1","status":200}', '{"url":"/DVWA/login.php","status":302}', '{"url":"/DVWA/index.php?js=1"}']:
    assert not drop_static.search(line), line
for line in ["2026-12-05T09:00:00.1+00:00 victim gnome-shell[1234]: JS ERROR", "2026-12-05T09:00:00.1+00:00 victim dbus-daemon[789]: [session] Activating"]:
    assert drop_noise.search(line), line
for line in ["2026-12-05T09:00:00.1+00:00 victim systemd[1]: Started ssh.service", "2026-12-05T09:00:00.1+00:00 victim sudo: alice : COMMAND=/bin/ls",
             "2026-12-05T09:00:00.1+00:00 victim kernel: [UFW BLOCK] IN=ens33 SRC=10.1.1.100"]:
    assert not drop_noise.search(line), line
print("data-minimization filters OK (static assets and desktop noise dropped, security events kept)")

# ---- forwarder configs
kali_uf = os.path.join(ROOT, "forwarders", "kali", "siem_uf", "local", "inputs.conf")
if os.path.exists(kali_uf):
    for st, kv in parse_conf(kali_uf).items():
        assert "index" in kv and kv["index"].strip(), f"kali forwarder input {st}: missing index"

for f in ["linux", "windows"]:
    fpath = os.path.join(os.path.dirname(APP), "forwarders", f, "inputs.conf")
    if os.path.exists(fpath):
        for st, kv in parse_conf(fpath).items():
            assert kv.get("index") in indexes, f"{f} forwarder input {st}: index {kv.get('index')}"
print("forwarder inputs OK")

# ---- dashboards (every view in the app)
nviews = nq = 0
for vf in sorted(glob.glob(f"{APP}/default/data/ui/views/*.xml")):
    tree = ET.parse(vf)
    queries = [q.text for q in tree.iter("query")]
    assert len(queries) >= 1, vf
    for q in queries:
        assert balanced(re.sub(r"\$[A-Za-z_.]+\$", "x", q)), f"{vf}: {q}"
        for m in re.findall(r"`(\w+)`", q):
            assert m in macros, f"{vf} uses undefined macro {m}"
    nviews += 1; nq += len(queries)
assert nviews >= 2
parse_conf(f"{APP}/default/authorize.conf")
ET.parse(f"{APP}/default/data/ui/nav/default.xml")
print("dashboards OK:", nviews, "views,", nq, "panel searches")

# ---- DVWA application logger (PHP is not runnable here: check structure and test its attack regex in Python)
php = open(os.path.join(ROOT, "web_logging", "siem_app_logger.php")).read()
assert php.count("{") == php.count("}") and php.count("(") == php.count(")"), "PHP braces/parentheses unbalanced"
assert "$_SESSION['dvwa']['username']" in php, "logger must read the user from DVWA's session structure"
assert "password" in php and "$_POST['password']" not in php, "logger must never read the password field"
m = re.search(r"\$pattern = '~(.*)~i';", php)
assert m, "attack regex not found"
atk = re.compile(m.group(1).replace("\\x27", "'"), re.I)
for bad in ["1' OR '1'='1", "1 UNION SELECT user,password FROM users", "<script>alert(1)</script>", "../../etc/passwd",
            "127.0.0.1; cat /etc/passwd", "x' --", "SELECT * FROM users"]:
    assert atk.search(bad), f"missed attack payload: {bad}"
for good in ["admin", "hello world", "10.1.1.100", "alice@victim.local", "report 2026-12-05"]:
    assert not atk.search(good), f"false positive: {good}"
assert "DVWA" in macros["webapp_url"]["definition"]
assert "SIEM - ALERT - Web application attack payload (DVWA)" in saved
conf = open(os.path.join(ROOT, "web_logging", "siem-dvwa-logging.conf")).read()
assert "mod_php7.c" in conf and "mod_php.c" in conf, "Apache snippet must cover both PHP 7 and PHP 8 module names"
print("DVWA logger regex OK (7 attack payloads caught, 5 benign values ignored)")
print("ALL SPLUNK APP CHECKS PASSED")