import json

import pytest

from tracehound.models import Source
from tracehound.parsers import UnknownFormatError, detect_format, parse
from tracehound.parsers.auth_log import parse_auth_log
from tracehound.parsers.cloudtrail import parse_cloudtrail
from tracehound.parsers.endpoint import parse_endpoint
from tracehound.parsers.web import parse_web_log

AUTH = """\
2026-12-01T09:00:01.000+00:00 bastion01 sshd[100]: Failed password for invalid user admin from 203.0.113.5 port 50 ssh2
2026-12-01T09:00:03.000+00:00 bastion01 sshd[101]: Accepted publickey for alice from 198.51.100.10 port 5001 ssh2
2026-12-01T09:00:04.000+00:00 bastion01 sudo[102]:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash
2026-12-01T09:00:05.000+00:00 bastion01 useradd[103]: new user: name=eve, UID=1005, GID=1005, home=/home/eve
2026-12-01T09:00:06.000+00:00 bastion01 crontab[104]: (root) REPLACE (root)
this line is garbage
Dec  1 09:00:07 bastion01 sshd[105]: Invalid user oracle from 203.0.113.5 port 5002
"""


def test_auth_log_actions():
    events = parse_auth_log(AUTH, year=2026)
    assert [e.action for e in events] == [
        "ssh_login",
        "ssh_login",
        "sudo",
        "user_created",
        "cron_modified",
        "ssh_invalid_user",
    ]
    failed, ok, sudo, useradd, cron, invalid = events
    assert (failed.outcome, failed.user, failed.src_ip) == ("failure", "admin", "203.0.113.5")
    assert failed.fields["invalid_user"] is True
    assert (ok.outcome, ok.user, ok.fields["method"]) == ("success", "alice", "publickey")
    assert sudo.fields["command"] == "/bin/bash" and sudo.fields["target_user"] == "root"
    assert useradd.fields["new_user"] == "eve"
    assert cron.user == "root"
    assert invalid.timestamp.year == 2026 and invalid.timestamp.tzinfo is not None


def test_event_ids_are_deterministic():
    assert [e.id for e in parse_auth_log(AUTH, year=2026)] == [e.id for e in parse_auth_log(AUTH, year=2026)]


def test_web_log_decodes_payloads():
    line = (
        '203.0.113.7 - - [01/Dec/2026:09:00:00 +0000] "GET /p.php?id=1%20UNION%20SELECT%201 HTTP/1.1" '
        '200 512 "-" "curl/8.0"'
    )
    (ev,) = parse_web_log(line + "\nnot a log line\n", host="web02")
    assert ev.host == "web02" and ev.src_ip == "203.0.113.7"
    assert ev.fields["status"] == 200 and ev.fields["path"] == "/p.php"
    assert "UNION SELECT" in ev.fields["url_decoded"]
    assert ev.fields["user_agent"] == "curl/8.0"


def test_endpoint_jsonl():
    lines = "\n".join(
        [
            json.dumps(
                {
                    "timestamp": "2026-12-01T09:00:00Z",
                    "host": "WS-1",
                    "event_id": 1,
                    "user": "bob",
                    "image": "cmd.exe",
                    "command_line": "cmd /c whoami",
                }
            ),
            json.dumps({"timestamp": "2026-12-01T09:00:01Z", "host": "WS-1", "event_id": 4625, "src_ip": "192.0.2.4"}),
            "{not json",
        ]
    )
    proc, logon = parse_endpoint(lines)
    assert proc.action == "process_create" and proc.fields["command_line"] == "cmd /c whoami"
    assert (logon.action, logon.outcome, logon.src_ip) == ("logon", "failure", "192.0.2.4")


def test_cloudtrail_formats():
    rec = {
        "eventTime": "2026-12-01T09:00:00Z",
        "eventName": "ConsoleLogin",
        "sourceIPAddress": "203.0.113.9",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::1:user/alice"},
        "responseElements": {"ConsoleLogin": "Failure"},
        "additionalEventData": {"MFAUsed": "No"},
    }
    for text in (json.dumps({"Records": [rec]}), json.dumps([rec]), json.dumps(rec)):
        (ev,) = parse_cloudtrail(text)
        assert (ev.user, ev.outcome, ev.fields["mfa_used"]) == ("alice", "failure", "No")


@pytest.mark.parametrize(
    "text,expected",
    [
        (AUTH, Source.AUTH),
        ('192.0.2.1 - - [01/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"', Source.WEB),
        ('{"timestamp": "2026-12-01T09:00:00Z", "event_id": 1}', Source.ENDPOINT),
        ('{"Records": [{"eventName": "ListBuckets"}]}', Source.CLOUD),
    ],
)
def test_detect_format(text, expected):
    assert detect_format(text) == expected


@pytest.mark.parametrize("text", ["", "hello world", "1,2,3\n4,5,6"])
def test_detect_format_rejects_unknown(text):
    with pytest.raises(UnknownFormatError):
        parse(text)
