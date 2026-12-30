/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>

#define main trustd_main
#include "trustd.c"
#undef main

static uid_t peer_uid;

int __real_sd_varlink_get_peer_uid(sd_varlink *link, uid_t *ret);

int __wrap_sd_varlink_get_peer_uid(sd_varlink *link, uid_t *ret) {
        uid_t uid;
        int r;

        r = __real_sd_varlink_get_peer_uid(link, &uid);
        if (r < 0)
                return r;
        if (uid != getuid() || peer_uid == (uid_t) -1)
                return -EPERM;
        *ret = peer_uid;
        return 0;
}

int main(int argc, char **argv) {
        TrackedSession other = { .id = "other-session" };
        TrackedSession first = { .id = "test-session", .next = &other };
        AuthEvent b = {
                .user = "other-user", .uid = 64002, .session = other.id,
                .service = "other-login", .tty = "tty2", .rhost = "other.example",
                .qualifies_for_freshness = true,
        };
        AuthEvent a = {
                .user = "test-user", .uid = 64001, .session = first.id,
                .service = "test-login", .tty = "tty1", .rhost = "test.example",
                .qualifies_for_freshness = true, .next = &b,
        };
        RuntimeEvent last = { .desc = "{\"uid\":64002}" };
        RuntimeEvent head = { .desc = "{\"uid\":64001}", .next = &last };
        Manager m = {
                .fresh_window = 300,
                .sessions = &first,
                .events = &a,
                .n_events = 2,
                .runtime_log = &head,
                .runtime_tail = &last,
                .n_runtime = 2,
                .n_lock_summaries = 1,
                .lock_summaries = { { .session = "other-session", .changes = 17, .state = 1, .invalidated = true } },
                .listener_lock = -1,
        };
        const char *directory = getenv("RUNTIME_DIRECTORY");
        sigset_t signals;

        assert(argc == 2);
        assert(directory && strncmp(directory, "/tmp/platformd-test.", 20) == 0);
        assert(setenv("PLATFORMD_TRUST_TEST_SESSION", "multiple", 1) == 0);
        peer_uid = (uid_t) strtoul(argv[1], NULL, 10);
        manager_instance = &m;
        record_session_verification(&first, now_boottime(), now_real(), true);
        record_session_verification(&other, now_boottime(), now_real(), false);

        assert(sd_event_new(&m.event) >= 0);
        sigemptyset(&signals);
        sigaddset(&signals, SIGTERM);
        sigaddset(&signals, SIGCHLD);
        assert(sigprocmask(SIG_BLOCK, &signals, NULL) == 0);
        assert(sd_event_add_signal(m.event, NULL, SIGTERM, NULL, NULL) >= 0);
        assert(setup_varlink(&m) >= 0);
        puts("READY");
        assert(fflush(stdout) == 0);
        assert(sd_event_loop(m.event) == 0);
        sd_varlink_server_unref(m.varlink);
        close(m.listener_lock);
        sd_event_unref(m.event);
        return 0;
}
