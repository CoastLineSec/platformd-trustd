/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <systemd/sd-json.h>
#include <systemd/sd-varlink.h>

#include "runtime-event.h"

static void call(sd_varlink *link, const char *method, sd_json_variant *parameters, bool success,
                  sd_json_variant **ret) {
        const char *error = NULL;
        sd_json_variant *reply = NULL;

        assert(sd_varlink_call(link, method, parameters, &reply, &error) >= 0);
        assert(!error == success);
        if (ret)
                *ret = sd_json_variant_ref(reply);
}

typedef enum {
        LOGIN_COMPLETE,
        LOGIN_DISCONNECT,
        LOGIN_WRONG_UID,
} LoginMode;

static int run(const char *service, LoginMode mode, const char *services, bool fresh) {
        char directory[] = "/tmp/platformd-login-wire.XXXXXX", *socket = NULL, *lock = NULL;
        sd_json_variant *parameters = NULL, *reply = NULL, *events, *event;
        sd_varlink *link = NULL, *other = NULL;
        RuntimeTimestamp timestamp;
        pid_t child;
        int status, result = 0, r = -ENOENT;

        assert(mkdtemp(directory));
        assert(asprintf(&socket, "%s/io.platformd.Trust", directory) >= 0);
        assert(asprintf(&lock, "%s/lock", directory) >= 0);
        child = fork();
        assert(child >= 0);
        if (child == 0) {
                assert(setenv("RUNTIME_DIRECTORY", directory, 1) == 0);
                if (services)
                        assert(setenv("PLATFORMD_TRUST_LOGIN_SERVICES", services, 1) == 0);
                else
                        assert(unsetenv("PLATFORMD_TRUST_LOGIN_SERVICES") == 0);
                execl(service, service, (char *) NULL);
                _exit(EXIT_FAILURE);
        }
        for (unsigned i = 0; i < 200; i++) {
                r = sd_varlink_connect_address(&link, socket);
                if (r >= 0)
                        break;
                usleep(10000);
        }
        assert(r >= 0);
        r = sd_varlink_get_peer_pidfd(link);
        if (r == -ENOPROTOOPT || r == -EOPNOTSUPP || r == -ENOSYS) {
                result = 77;
                goto finish;
        }
        assert(r >= 0);
        assert(sd_varlink_set_relative_timeout(link, 1000000) >= 0);
        assert(runtime_timestamp_now(&timestamp) == 0);
        assert(timestamp.boottime_usec > 5000000 && timestamp.realtime_usec > 5000000);
        timestamp.boottime_usec -= 5000000;
        timestamp.realtime_usec -= 5000000;
        assert(sd_json_buildo(&parameters,
                             SD_JSON_BUILD_PAIR_STRING("user", "test-user"),
                             SD_JSON_BUILD_PAIR_UNSIGNED("uid", getuid()),
                             SD_JSON_BUILD_PAIR_STRING("pamService", "test-login"),
                             SD_JSON_BUILD_PAIR_UNSIGNED("authenticationBoottimeUSec", timestamp.boottime_usec),
                             SD_JSON_BUILD_PAIR_UNSIGNED("authenticationRealtimeUSec", timestamp.realtime_usec)) >= 0);
        call(link, "io.platformd.Trust.BeginLoginAuthentication", parameters, true, NULL);
        parameters = sd_json_variant_unref(parameters);
        call(link, "io.platformd.Trust.ListAuthEvents", NULL, true, &reply);
        assert(sd_json_variant_elements(sd_json_variant_by_key(reply, "events")) == 0);
        reply = sd_json_variant_unref(reply);
        assert(sd_json_buildo(&parameters,
                             SD_JSON_BUILD_PAIR_STRING("user", "test-user"),
                             SD_JSON_BUILD_PAIR_UNSIGNED("uid", getuid() + (mode == LOGIN_WRONG_UID))) >= 0);
        assert(sd_varlink_connect_address(&other, socket) >= 0);
        assert(sd_varlink_set_relative_timeout(other, 1000000) >= 0);
        call(other, "io.platformd.Trust.CompleteLoginAuthentication", parameters, false, NULL);
        if (mode == LOGIN_DISCONNECT)
                link = sd_varlink_close_unref(link);
        else {
                call(link, "io.platformd.Trust.CompleteLoginAuthentication", parameters, mode == LOGIN_COMPLETE, NULL);
                call(link, "io.platformd.Trust.CompleteLoginAuthentication", parameters, false, NULL);
        }
        parameters = sd_json_variant_unref(parameters);
        call(other, "io.platformd.Trust.ListAuthEvents", NULL, true, &reply);
        events = sd_json_variant_by_key(reply, "events");
        assert(sd_json_variant_is_array(events));
        assert(sd_json_variant_elements(events) == (mode == LOGIN_COMPLETE ? 1 : 0));
        if (mode == LOGIN_COMPLETE) {
                event = sd_json_variant_by_index(events, 0);
                assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(event, "pamService")), "test-login") == 0);
                assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(event, "phase")), "login") == 0);
                assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(event, "declaredMethod")), "pam-policy") == 0);
                assert(sd_json_variant_unsigned(sd_json_variant_by_key(event, "realtimeUSec")) == timestamp.realtime_usec);
                assert(sd_json_variant_is_boolean(sd_json_variant_by_key(event, "qualifiesForFreshness")));
                assert(sd_json_variant_boolean(sd_json_variant_by_key(event, "qualifiesForFreshness")) == fresh);
        }
        reply = sd_json_variant_unref(reply);
        assert(sd_json_buildo(&parameters,
                             SD_JSON_BUILD_PAIR_STRING("policy", "fresh-user-verification"),
                             SD_JSON_BUILD_PAIR_STRING("sessionId", "test-session")) >= 0);
        call(other, "io.platformd.Trust.EvaluatePolicy", parameters, true, &reply);
        sd_json_variant *policy = sd_json_variant_by_key(reply, "result");
        assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(policy, "result")),
                      fresh ? "policy-satisfied" : "denied") == 0);
        assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(policy, "reasonCode")),
                      fresh ? "verification-fresh" : "verification-missing") == 0);
        assert(sd_json_variant_is_string(sd_json_variant_by_key(policy, "verificationSource")));
        assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(policy, "verificationSource")),
                      fresh ? "pam-login" : "") == 0);
        sd_json_variant_unref(reply);
        sd_json_variant_unref(parameters);
finish:
        sd_varlink_unref(link);
        sd_varlink_unref(other);
        assert(kill(child, SIGTERM) == 0);
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        assert(unlink(socket) == 0);
        assert(unlink(lock) == 0);
        assert(rmdir(directory) == 0);
        free(socket);
        free(lock);
        return result;
}

int main(int argc, char **argv) {
        static const struct {
                LoginMode mode;
                const char *services;
                bool fresh;
        } cases[] = {
                { LOGIN_COMPLETE,   NULL,                                           false },
                { LOGIN_COMPLETE,   "",                                             false },
                { LOGIN_COMPLETE,   "test-login-other pre-test-login TEST-LOGIN *", false },
                { LOGIN_COMPLETE,   "other\ttest-login  another",                   true  },
                { LOGIN_DISCONNECT, "test-login",                                   false },
                { LOGIN_WRONG_UID,  "test-login",                                   false },
        };

        assert(argc == 2);
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
                int r = run(argv[1], cases[i].mode, cases[i].services, cases[i].fresh);

                if (r != 0)
                        return r;
        }
        return 0;
}
