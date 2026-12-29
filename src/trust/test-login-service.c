/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>

#define main trustd_main
#include "trustd.c"
#undef main

static pid_t session_leader;

int __real_sd_varlink_get_peer_uid(sd_varlink *link, uid_t *ret);

int __wrap_sd_varlink_get_peer_uid(sd_varlink *link, uid_t *ret) {
        uid_t uid;
        int r;

        r = __real_sd_varlink_get_peer_uid(link, &uid);
        if (r < 0)
                return r;
        if (uid != getuid())
                return -EPERM;
        r = sd_varlink_get_peer_pid(link, &session_leader);
        if (r < 0)
                return r;
        *ret = 0;
        return 0;
}

int __wrap_sd_pidfd_get_session(int pidfd, char **ret) {
        if (!manager_instance->logins)
                return -ENODATA;
        *ret = strdup("test-session");
        return *ret ? 0 : -ENOMEM;
}

int __wrap_sd_session_get_uid(const char *id, uid_t *ret) {
        if (!streq(id, "test-session"))
                return -ENXIO;
        *ret = getuid();
        return 0;
}

int __wrap_sd_session_get_leader(const char *id, pid_t *ret) {
        if (!streq(id, "test-session"))
                return -ENXIO;
        *ret = session_leader;
        return 0;
}

static int session_string(const char *id, const char *value, char **ret) {
        if (!streq(id, "test-session"))
                return -ENXIO;
        *ret = strdup(value);
        return *ret ? 0 : -ENOMEM;
}

int __wrap_sd_session_get_username(const char *id, char **ret) {
        return session_string(id, "test-user", ret);
}

int __wrap_sd_session_get_class(const char *id, char **ret) {
        return session_string(id, "user", ret);
}

int __wrap_sd_session_get_state(const char *id, char **ret) {
        return session_string(id, "active", ret);
}

int __wrap_sd_session_get_tty(const char *id, char **ret) {
        return session_string(id, "tty1", ret);
}

int __wrap_sd_session_is_active(const char *id) {
        return streq(id, "test-session") ? 1 : -ENXIO;
}

int __wrap_sd_session_is_remote(const char *id) {
        return streq(id, "test-session") ? 0 : -ENXIO;
}

int __wrap_sd_journal_send(const char *format, ...) {
        return 0;
}

int main(void) {
        Manager m = { .fresh_window = 300, .preparing_for_sleep = 0, .listener_lock = -1 };
        sigset_t signals;
        const char *directory = getenv("RUNTIME_DIRECTORY");

        assert(directory && strncmp(directory, "/tmp/", 5) == 0);
        m.login_services = getenv("PLATFORMD_TRUST_LOGIN_SERVICES");
        manager_instance = &m;
        assert(sd_event_new(&m.event) >= 0);
        sigemptyset(&signals);
        sigaddset(&signals, SIGTERM);
        sigaddset(&signals, SIGINT);
        sigaddset(&signals, SIGCHLD);
        assert(sigprocmask(SIG_BLOCK, &signals, NULL) == 0);
        assert(sd_event_add_signal(m.event, NULL, SIGTERM, NULL, NULL) >= 0);
        assert(sd_event_add_signal(m.event, NULL, SIGINT, NULL, NULL) >= 0);
        m.sessions = calloc(1, sizeof *m.sessions);
        assert(m.sessions);
        m.sessions->id = strdup("test-session");
        m.sessions->path = strdup("/org/freedesktop/login1/session/test_2dsession");
        assert(m.sessions->id && m.sessions->path);
        assert(setup_varlink(&m) >= 0);
        assert(sd_event_loop(m.event) == 0);
        while (m.backend_head) {
                BackendRequest *q = m.backend_head;

                m.backend_head = q->next;
                backend_free(q);
        }
        forget_sessions(&m);
        while (m.logins) {
                LoginAuthentication *q = m.logins;

                m.logins = q->next;
                login_authentication_free(q);
        }
        while (m.events) {
                AuthEvent *e = m.events;

                m.events = e->next;
                auth_event_free(e);
        }
        sd_varlink_server_unref(m.varlink);
        close(m.listener_lock);
        sd_event_unref(m.event);
        return 0;
}
