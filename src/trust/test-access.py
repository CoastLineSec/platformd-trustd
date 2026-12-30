#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import json
import os
import socket
import subprocess
import sys
import tempfile


SERVICE, TRUSTCTL = sys.argv[1:]
INTERFACE = "io.platformd.Trust"
USERS = {
    64001: ("test", "tty1", "pam-login"),
    64002: ("other", "tty2", "platformd-verifyd"),
}


def call(method, error=None, **parameters):
    request = {"method": f"{INTERFACE}.{method}", "parameters": parameters}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as link:
        link.settimeout(5)
        link.connect(os.environ["PLATFORMD_TRUST_SOCKET"])
        link.sendall(json.dumps(request).encode() + b"\0")
        data = bytearray()
        while not data.endswith(b"\0"):
            chunk = link.recv(65536)
            assert chunk and len(data) < 1024 * 1024
            data.extend(chunk)
    reply = json.loads(data[:-1])
    if error:
        assert reply.get("error") == f"{INTERFACE}.{error}" and not reply.get("parameters"), reply
        return reply
    assert "error" not in reply, reply
    return reply["parameters"]


def check_session(record, uid):
    name, tty, source = USERS[uid]
    assert record["id"] == f"{name}-session" and record["uid"] == uid
    assert record["user"] == f"{name}-user" and record["tty"] == tty
    assert record["secondsSinceVerification"] >= 0 and record["verificationRealtimeUSec"] > 0
    assert record["verificationSource"] == source


def policy_result(policy, session):
    result = call("EvaluatePolicy", policy=policy, sessionId=session)["result"]
    assert result.pop("sessionId") == session
    return result


def check_peer(peer):
    visible = [uid for uid in USERS if peer in (0, uid)]
    sessions = call("ListSessions")["sessions"]
    events = call("ListAuthEvents")["events"]
    assert [s["uid"] for s in sessions] == visible
    assert [e["uid"] for e in events] == visible
    for record in sessions:
        check_session(record, record["uid"])
    for event in events:
        name, tty, _ = USERS[event["uid"]]
        assert event["sessionId"] == f"{name}-session" and event["user"] == f"{name}-user"
        assert event["pamService"] == f"{name}-login" and event["remoteHost"] == f"{name}.example"
        assert event["tty"] == tty and event["qualifiesForFreshness"]

    absent = call("GetSessionTrust", "NoSuchSession", sessionId="missing")
    for uid, (name, _, source) in USERS.items():
        session = f"{name}-session"
        if uid not in visible:
            assert call("GetSessionTrust", "NoSuchSession", sessionId=session) == absent
            call("GetUserIdentity", "PermissionDenied", uid=uid)
            for policy in ("fresh-user-verification", "local-trusted-session", "verified-boot"):
                result = policy_result(policy, session)
                assert result == policy_result(policy, "missing")
                assert not result["verificationSource"]
                if policy != "verified-boot":
                    assert result["result"] == "denied" and result["reasonCode"] == "session-not-found"
            cli = subprocess.run([TRUSTCTL, "session", session], capture_output=True, timeout=5)
            assert cli.returncode == 1 and not cli.stdout and b"Session not found" in cli.stderr
            continue

        check_session(call("GetSessionTrust", sessionId=session)["session"], uid)
        identity = call("GetUserIdentity", uid=uid)
        assert identity["uid"] == uid and identity["userName"] == f"{name}-user"
        result = policy_result("fresh-user-verification", session)
        assert result["result"] == "policy-satisfied" and result["verificationSource"] == source
        assert policy_result("local-trusted-session", session)["verificationSource"] == source

    cli = subprocess.run([TRUSTCTL, "runtime-log"], capture_output=True, timeout=5)
    if peer == 0:
        log = call("GetRuntimeLog")["events"]
        assert [json.loads(e["description"])["uid"] for e in log] == list(USERS)
        assert cli.returncode == 0 and b"changes=17 state=locked" in cli.stdout
    else:
        call("GetRuntimeLog", "PermissionDenied")
        assert cli.returncode == 1 and not cli.stdout and b"requires UID 0" in cli.stderr


def check_missing_credentials():
    call("ListSessions", "PermissionDenied")
    call("GetSessionTrust", "PermissionDenied", sessionId="test-session")
    call("GetUserIdentity", "PermissionDenied", uid=64001)
    call("EvaluatePolicy", "PermissionDenied", policy="fresh-user-verification", sessionId="test-session")
    call("ListAuthEvents", "PermissionDenied")
    call("GetRuntimeLog", "PermissionDenied")


for peer in (0, *USERS, 64003, -1):
    with tempfile.TemporaryDirectory() as directory:
        os.environ["RUNTIME_DIRECTORY"] = directory
        os.environ["PLATFORMD_TRUST_SOCKET"] = os.path.join(directory, INTERFACE)
        with subprocess.Popen([SERVICE, str(peer)], stdout=subprocess.PIPE) as service:
            try:
                assert service.stdout.readline() == b"READY\n"
                if peer < 0:
                    check_missing_credentials()
                else:
                    check_peer(peer)
            finally:
                service.terminate()
                assert service.wait(timeout=5) == 0
