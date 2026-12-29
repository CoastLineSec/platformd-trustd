/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>
#include <sys/eventfd.h>

#define main trustd_main
#include "trustd.c"
#undef main

static RuntimeTimestamp current;
static uid_t peer_uid, session_uid;
static pid_t peer_pid, session_leader;
static int peer_pidfd, pidfd_error, session_error, session_remote, clock_error;
static bool peer_in_session;
static const char *session_user, *session_class, *session_state, *reply_error;
static sd_json_variant *last_reply;

int __real_runtime_timestamp_now(RuntimeTimestamp *ret);

int __wrap_runtime_timestamp_now(RuntimeTimestamp *ret) {
        if (clock_error)
                return clock_error;
        *ret = current;
        return 0;
}

int __wrap_sd_varlink_get_peer_uid(sd_varlink *link, uid_t *ret) {
        *ret = peer_uid;
        return 0;
}

int __wrap_sd_varlink_get_peer_pid(sd_varlink *link, pid_t *ret) {
        *ret = peer_pid;
        return 0;
}

int __wrap_sd_varlink_get_peer_pidfd(sd_varlink *link) {
        return pidfd_error ?: peer_pidfd;
}

int __wrap_sd_pidfd_get_session(int pidfd, char **ret) {
        if (session_error)
                return session_error;
        if (!peer_in_session)
                return -ENODATA;
        *ret = strdup("test-session");
        return *ret ? 0 : -ENOMEM;
}

int __wrap_sd_session_get_uid(const char *id, uid_t *ret) {
        assert(streq(id, "test-session"));
        *ret = session_uid;
        return 0;
}

int __wrap_sd_session_get_leader(const char *id, pid_t *ret) {
        assert(streq(id, "test-session"));
        *ret = session_leader;
        return 0;
}

static int session_string(const char *id, const char *value, char **ret) {
        assert(streq(id, "test-session"));
        if (!value)
                return -ENODATA;
        *ret = strdup(value);
        return *ret ? 0 : -ENOMEM;
}

int __wrap_sd_session_get_username(const char *id, char **ret) {
        return session_string(id, session_user, ret);
}

int __wrap_sd_session_get_class(const char *id, char **ret) {
        return session_string(id, session_class, ret);
}

int __wrap_sd_session_get_state(const char *id, char **ret) {
        return session_string(id, session_state, ret);
}

int __wrap_sd_session_get_tty(const char *id, char **ret) {
        return session_string(id, "tty1", ret);
}

int __wrap_sd_session_is_active(const char *id) {
        return streq(id, "test-session") ? 1 : -ENXIO;
}

int __wrap_sd_session_is_remote(const char *id) {
        return streq(id, "test-session") ? session_remote : -ENXIO;
}

int __wrap_sd_varlink_reply(sd_varlink *link, sd_json_variant *parameters) {
        assert(sd_json_variant_is_object(parameters));
        last_reply = sd_json_variant_unref(last_reply);
        last_reply = sd_json_variant_ref(parameters);
        return 0;
}

int __wrap_sd_varlink_error(sd_varlink *link, const char *error, sd_json_variant *parameters) {
        reply_error = error;
        return 0;
}

int __wrap_sd_journal_send(const char *format, ...) {
        return 0;
}

int __wrap_worker_start(sd_event *event, uint64_t timeout_usec, WorkerRun run, WorkerDone done,
                        void *userdata, Worker **ret) {
        *ret = (Worker *) (uintptr_t) 1;
        return 0;
}

void __wrap_worker_free(Worker *worker) {
        assert(!worker || worker == (Worker *) (uintptr_t) 1);
}

static sd_varlink *connection(void) {
        sd_varlink *link = NULL;
        int pair[2];

        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
        assert(sd_varlink_connect_fd(&link, pair[0]) >= 0);
        close(pair[1]);
        return link;
}

static void setup(Manager *m) {
        *m = (Manager) { .fresh_window = 300, .preparing_for_sleep = 0 };
        manager_instance = m;
        assert(sd_event_new(&m->event) >= 0);
        m->sessions = calloc(1, sizeof *m->sessions);
        assert(m->sessions);
        m->sessions->id = strdup("test-session");
        m->sessions->path = strdup("/org/freedesktop/login1/session/test_2dsession");
        assert(m->sessions->id && m->sessions->path);
        peer_uid = 0;
        session_uid = 1000;
        peer_pid = session_leader = 100;
        peer_pidfd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        assert(peer_pidfd >= 0);
        pidfd_error = session_error = clock_error = 0;
        session_remote = 0;
        peer_in_session = false;
        session_user = "test-user";
        session_class = "user";
        session_state = "active";
        reply_error = NULL;
        assert(__real_runtime_timestamp_now(&current) == 0);
}

static void clear(Manager *m) {
        forget_sessions(m);
        while (m->logins) {
                LoginAuthentication *q = m->logins;

                m->logins = q->next;
                login_authentication_free(q);
        }
        while (m->events) {
                AuthEvent *e = m->events;

                m->events = e->next;
                auth_event_free(e);
        }
        while (m->backend_head) {
                BackendRequest *q = m->backend_head;

                m->backend_head = q->next;
                backend_free(q);
        }
        sd_event_unref(m->event);
        last_reply = sd_json_variant_unref(last_reply);
        close(peer_pidfd);
}

static sd_json_variant *begin_parameters(void) {
        sd_json_variant *parameters = NULL;

        assert(sd_json_buildo(&parameters,
                             SD_JSON_BUILD_PAIR_STRING("user", "test-user"),
                             SD_JSON_BUILD_PAIR_UNSIGNED("uid", 1000),
                             SD_JSON_BUILD_PAIR_STRING("pamService", "test-login"),
                             SD_JSON_BUILD_PAIR_UNSIGNED("authenticationBoottimeUSec", current.boottime_usec),
                             SD_JSON_BUILD_PAIR_UNSIGNED("authenticationRealtimeUSec", current.realtime_usec)) >= 0);
        return parameters;
}

static int begin(Manager *m, sd_varlink *link) {
        sd_json_variant *parameters = begin_parameters();
        int r;

        reply_error = NULL;
        r = vl_begin_login_authentication(link, parameters, 0, m);
        sd_json_variant_unref(parameters);
        return r;
}

static int complete(Manager *m, sd_varlink *link, const char *user, uid_t uid) {
        sd_json_variant *parameters = NULL;
        int r;

        reply_error = NULL;
        assert(sd_json_buildo(&parameters,
                             SD_JSON_BUILD_PAIR_STRING("user", user),
                             SD_JSON_BUILD_PAIR_UNSIGNED("uid", uid)) >= 0);
        r = vl_complete_login_authentication(link, parameters, 0, m);
        sd_json_variant_unref(parameters);
        return r;
}

static void check_measured_event(Manager *m, const RuntimeTimestamp *authentication) {
        sd_json_variant *record = NULL, *payload;
        RuntimeEvent *event = m->backend_head->event;
        uint8_t baseline[32] = {}, original[32], changed[32];
        char *modified = NULL;

        assert(event && !m->backend_head->next);
        assert(sd_json_parse(event->desc, 0, &record, NULL, NULL) >= 0);
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(record, "source")),
                     "io.platformd.Trust.CompleteLoginAuthentication"));
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(record, "evidenceQuality")), "declared"));
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(record, "boottimeUSec")) == authentication->boottime_usec);
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(record, "realtimeUSec")) == authentication->realtime_usec);
        assert(event->when == authentication->realtime_usec);
        payload = sd_json_variant_by_key(record, "payload");
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(payload, "phase")), "login"));
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(payload, "declaredMethod")), "pam-policy"));
        assert(sd_json_variant_is_boolean(sd_json_variant_by_key(payload, "qualifiesForFreshness")));
        assert(sd_json_variant_boolean(sd_json_variant_by_key(payload, "qualifiesForFreshness")) ==
               m->events->qualifies_for_freshness);
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(payload, "peerPid")) == (uint64_t) peer_pid);
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(payload, "sessionLeader")) == (uint64_t) peer_pid);
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(payload, "completedBoottimeUSec")) == current.boottime_usec);
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(payload, "receivedBoottimeUSec")) == m->logins->received.boottime_usec);
        assert(runtime_event_replay(baseline, event->desc, original) == 0);
        assert(sd_json_variant_set_field_unsigned(&record, "boottimeUSec", authentication->boottime_usec + 1) >= 0);
        assert(sd_json_variant_format(record, 0, &modified) >= 0);
        assert(runtime_event_replay(baseline, modified, changed) == 0);
        assert(memcmp(original, changed, sizeof original) != 0);
        free(modified);
        sd_json_variant_unref(record);
}

static void check_policy(Manager *m, const char *code, const char *source) {
        sd_json_variant *parameters = NULL, *result;

        assert(sd_json_buildo(&parameters,
                             SD_JSON_BUILD_PAIR_STRING("policy", "fresh-user-verification"),
                             SD_JSON_BUILD_PAIR_STRING("sessionId", "test-session")) >= 0);
        assert(vl_evaluate_policy(NULL, parameters, 0, m) == 0);
        result = sd_json_variant_by_key(last_reply, "result");
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(result, "result")),
                     streq(code, "verification-fresh") ? "policy-satisfied" : "denied"));
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(result, "reasonCode")), code));
        assert(sd_json_variant_is_string(sd_json_variant_by_key(result, "verificationSource")));
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(result, "verificationSource")), source));
        sd_json_variant_unref(parameters);
}

static void test_success(bool newer_verification, bool unknown_lock, bool inherited_greeter) {
        Manager m;
        sd_varlink *link;
        RuntimeTimestamp authentication;

        setup(&m);
        m.login_services = "test-login";
        link = connection();
        assert(current.boottime_usec > 5000000);
        current.boottime_usec -= 5000000;
        current.realtime_usec -= 5000000;
        m.verification_invalidated_usec = current.boottime_usec - 1;
        authentication = current;
        if (inherited_greeter) {
                peer_in_session = true;
                session_class = "greeter";
        }
        if (unknown_lock)
                m.sessions->state.lock_state = -1;
        assert(begin(&m, link) == 0 && !reply_error);
        assert(m.logins && m.logins->pending && m.logins->expiry);
        assert(!m.events && !m.backend_head && m.sessions->state.last_verification_boottime_usec == 0);
        current.boottime_usec += 5000000;
        current.realtime_usec += 5000000;
        peer_in_session = true;
        session_class = "user";
        if (newer_verification)
                trust_session_record_verification(&m.sessions->state, current.boottime_usec - 1, current.realtime_usec - 1);
        assert(complete(&m, link, "test-user", 1000) == 0 && !reply_error);
        assert(!m.logins->pending && !m.logins->expiry);
        assert(m.events && m.events->qualifies_for_freshness && m.sessions->login_completed);
        assert(m.sessions->verification_from_login == !newer_verification);
        assert(m.sessions->state.last_verification_boottime_usec ==
               (newer_verification ? current.boottime_usec - 1 : authentication.boottime_usec));
        check_measured_event(&m, &authentication);
        if (unknown_lock) {
                check_policy(&m, "lock-state-unknown", "pam-login");
                trust_session_set_lock(&m.sessions->state, 0);
                check_policy(&m, "verification-fresh", "pam-login");
                query_locked_hint(&m, m.sessions);
                check_policy(&m, "lock-state-unknown", "");
                trust_session_set_lock(&m.sessions->state, 0);
                check_policy(&m, "verification-missing", "");
        } else
                check_policy(&m, "verification-fresh", newer_verification ? "platformd-verifyd" : "pam-login");
        assert(complete(&m, link, "test-user", 1000) == 0 && reply_error);
        assert(begin(&m, link) == 0 && reply_error);
        assert(m.n_events == 1);
        on_disconnect(NULL, link, &m);
        assert(!m.logins);
        sd_varlink_unref(link);
        clear(&m);
}

static void test_login_epoch(bool invalidate_before_begin, uint64_t delay) {
        Manager m;
        sd_varlink *link;
        sd_json_variant *parameters;

        setup(&m);
        m.login_services = "test-login";
        link = connection();
        parameters = begin_parameters();
        if (!invalidate_before_begin)
                assert(vl_begin_login_authentication(link, parameters, 0, &m) == 0 && !reply_error);

        current.boottime_usec += delay;
        invalidate_verification_epoch(&m);
        current.boottime_usec++;
        assert(m.sessions->verification_invalidated_usec == 0);
        if (invalidate_before_begin) {
                assert(vl_begin_login_authentication(link, parameters, 0, &m) == 0);
                assert(reply_error && streq(reply_error, "io.platformd.Trust.InvalidLoginAuthentication"));
                assert(!m.logins);
        }
        peer_in_session = true;
        assert(complete(&m, link, "test-user", 1000) == 0);
        assert(reply_error && streq(reply_error, "io.platformd.Trust.InvalidLoginAuthentication"));
        assert(!m.logins || !m.logins->pending);
        assert(!m.events && !m.backend_head && !m.sessions->login_completed);
        check_policy(&m, "verification-missing", "");
        sd_json_variant_unref(parameters);
        sd_varlink_unref(link);
        clear(&m);
}

static void test_audit_login(bool verified) {
        Manager m;
        sd_varlink *link;
        RuntimeTimestamp authentication;

        setup(&m);
        link = connection();
        authentication = current;
        if (verified) {
                m.login_services = "other-login";
                trust_session_record_verification(&m.sessions->state, current.boottime_usec - 1, current.realtime_usec - 1);
        }
        assert(begin(&m, link) == 0 && !reply_error);
        peer_in_session = true;
        assert(complete(&m, link, "test-user", 1000) == 0 && !reply_error);
        assert(m.sessions->login_completed && m.n_events == 1 && !m.events->qualifies_for_freshness);
        assert(m.sessions->state.last_verification_boottime_usec == (verified ? current.boottime_usec - 1 : 0));
        check_measured_event(&m, &authentication);
        check_policy(&m, verified ? "verification-fresh" : "verification-missing", verified ? "platformd-verifyd" : "");
        sd_varlink_unref(link);
        clear(&m);
}

static void test_rejected_begin(void) {
        for (unsigned mode = 0; mode < 17; mode++) {
                Manager m;
                sd_varlink *link;
                sd_json_variant *parameters;
                int r;

                setup(&m);
                link = connection();
                parameters = begin_parameters();
                switch (mode) {
                case 0: peer_uid = 1000; break;
                case 1: pidfd_error = -EOPNOTSUPP; break;
                case 2: assert(eventfd_write(peer_pidfd, 1) == 0); break;
                case 3: peer_in_session = true; break;
                case 4: session_error = -EIO; break;
                case 5: m.preparing_for_sleep = -1; break;
                case 6: m.preparing_for_sleep = 1; break;
                case 7: assert(sd_json_variant_set_field_unsigned(&parameters, "authenticationBoottimeUSec", current.boottime_usec + 1) >= 0); break;
                case 8: assert(sd_json_variant_set_field_unsigned(&parameters, "authenticationRealtimeUSec", current.realtime_usec + 1) >= 0); break;
                case 9: current.boottime_usec += LOGIN_AUTHENTICATION_AGE_USEC; break;
                case 10: assert(sd_json_variant_set_field_unsigned(&parameters, "authenticationBoottimeUSec", 0) >= 0); break;
                case 11: assert(sd_json_variant_set_field_string(&parameters, "authenticationRealtimeUSec", "1") >= 0); break;
                case 12: assert(sd_json_variant_set_field_string(&parameters, "user", "bad\nuser") >= 0); break;
                case 13: clock_error = -EIO; break;
                case 14: peer_in_session = true; session_class = "manager"; break;
                case 15: peer_in_session = true; session_class = NULL; break;
                case 16: current.realtime_usec += LOGIN_AUTHENTICATION_AGE_USEC; break;
                }
                r = vl_begin_login_authentication(link, parameters, 0, &m);
                assert((r == 0 && reply_error) || r == -EIO);
                assert(!m.logins && !m.events);
                sd_json_variant_unref(parameters);
                sd_varlink_unref(link);
                clear(&m);
        }
}

static void test_rejected_completion(void) {
        for (unsigned mode = 0; mode < 20; mode++) {
                Manager m;
                sd_varlink *link;
                const char *user = "test-user";
                uid_t uid = 1000;
                int r;

                setup(&m);
                link = connection();
                assert(begin(&m, link) == 0 && !reply_error);
                peer_in_session = true;
                switch (mode) {
                case 0: user = "other-user"; break;
                case 1: uid++; break;
                case 2: peer_pid++; break;
                case 3: session_leader++; break;
                case 4: session_uid++; break;
                case 5: session_user = "other-user"; break;
                case 6: session_class = "greeter"; break;
                case 7: session_state = "closing"; break;
                case 8: peer_in_session = false; break;
                case 9: current.boottime_usec += LOGIN_AUTHENTICATION_AGE_USEC; break;
                case 10: current.realtime_usec--; break;
                case 11: current.boot_id.bytes[0] ^= 1; break;
                case 12: assert(eventfd_write(peer_pidfd, 1) == 0); break;
                case 13: m.sessions->login_completed = true; break;
                case 14: m.sessions->state.lock_state = 1; break;
                case 15:
                        current.boottime_usec++;
                        invalidate_session_verification(m.sessions);
                        m.sessions->state.lock_state = 0;
                        break;
                case 16: clock_error = -EIO; break;
                case 17:
                        current.boottime_usec++;
                        query_locked_hint(&m, m.sessions);
                        assert(m.sessions->state.lock_state == -1);
                        break;
                case 18: session_error = -ESRCH; break;
                case 19: invalidate_session_verification(m.sessions); break;
                }
                r = complete(&m, link, user, uid);
                assert((r == 0 && reply_error) || r == -EIO);
                assert(!m.logins->pending && !m.events && !m.backend_head);
                assert(m.sessions->state.last_verification_boottime_usec == 0);
                sd_varlink_unref(link);
                clear(&m);
        }
}

static void test_rejected_locality(int remote, bool listed) {
        Manager m;
        sd_varlink *link;

        setup(&m);
        if (listed)
                m.login_services = "test-login";
        link = connection();
        assert(begin(&m, link) == 0 && !reply_error);
        peer_in_session = true;
        session_remote = remote;
        assert(complete(&m, link, "test-user", 1000) == 0);
        assert(reply_error && streq(reply_error, "io.platformd.Trust.InvalidLoginAuthentication"));
        assert(!m.logins->pending && !m.sessions->login_completed);
        assert(!m.events && m.n_events == 0 && !m.backend_head);
        assert(m.sessions->state.last_verification_boottime_usec == 0);
        check_policy(&m, "verification-missing", "");
        sd_varlink_unref(link);
        clear(&m);
}

static void test_cancellation(void) {
        for (unsigned mode = 0; mode < 7; mode++) {
                Manager m;
                sd_varlink *link, *other;

                setup(&m);
                link = connection();
                other = connection();
                assert(begin(&m, link) == 0 && !reply_error);
                assert(complete(&m, other, "test-user", 1000) == 0 && reply_error);
                assert(m.logins->pending);
                switch (mode) {
                case 0: on_disconnect(NULL, link, &m); break;
                case 1: assert(begin(&m, link) == 0 && reply_error); break;
                case 2: set_preparing_for_sleep(&m, 1); break;
                case 3: forget_sessions(&m); break;
                case 4: assert(on_login_authentication_expired(m.logins->expiry, 0, m.logins) == 0); break;
                case 5: assert(begin(&m, other) == 0 && reply_error); break;
                case 6:
                        assert(sd_event_source_set_time(m.logins->expiry, 1) >= 0);
                        assert(sd_event_run(m.event, 100000) > 0);
                        assert(!m.logins->pending);
                        break;
                }
                peer_in_session = true;
                assert(complete(&m, link, "test-user", 1000) == 0 && reply_error);
                assert(!m.events && !m.backend_head);
                sd_varlink_unref(other);
                sd_varlink_unref(link);
                clear(&m);
        }
}

static void test_limit(void) {
        Manager m;
        sd_varlink *link;

        setup(&m);
        for (unsigned i = 0; i < LOGIN_AUTHENTICATION_MAX; i++) {
                link = connection();
                peer_pid++;
                assert(begin(&m, link) == 0 && !reply_error);
                sd_varlink_unref(link);
        }
        link = connection();
        peer_pid++;
        assert(begin(&m, link) == -EBUSY);
        sd_varlink_unref(link);
        clear(&m);
}

int main(void) {
        test_success(false, false, false);
        test_success(true, false, false);
        test_success(false, true, false);
        test_success(false, false, true);
        test_login_epoch(true, 0);
        test_login_epoch(true, 1);
        test_login_epoch(false, 0);
        test_login_epoch(false, 1);
        test_audit_login(false);
        test_audit_login(true);
        test_rejected_begin();
        test_rejected_completion();
        test_rejected_locality(1, true);
        test_rejected_locality(-ENODATA, true);
        test_rejected_locality(1, false);
        test_rejected_locality(-ENODATA, false);
        test_cancellation();
        test_limit();
        return 0;
}
