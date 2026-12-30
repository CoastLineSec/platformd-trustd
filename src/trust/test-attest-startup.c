/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <tss2/tss2_esys.h>

#include "attestation-verify.h"

static FILE *fixture_fopen(const char *path, const char *mode);

#define fopen fixture_fopen
#define main trustd_main
#include "trustd.c"
#undef main
#undef fopen

static unsigned extensions;

TSS2_RC __real_Esys_NV_Extend(ESYS_CONTEXT *context, ESYS_TR auth, ESYS_TR nv,
                              ESYS_TR session1, ESYS_TR session2, ESYS_TR session3,
                              const TPM2B_MAX_NV_BUFFER *data);

TSS2_RC __wrap_Esys_NV_Extend(ESYS_CONTEXT *context, ESYS_TR auth, ESYS_TR nv,
                              ESYS_TR session1, ESYS_TR session2, ESYS_TR session3,
                              const TPM2B_MAX_NV_BUFFER *data) {
        extensions++;
        return __real_Esys_NV_Extend(context, auth, nv, session1, session2, session3, data);
}

int __wrap_sd_varlink_get_peer_uid(sd_varlink *link, uid_t *ret) {
        *ret = 0;
        return 0;
}

int __wrap_sd_varlink_reply(sd_varlink *link, sd_json_variant *parameters) {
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

static void drain(Manager *m) {
        while (m->backend_head) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *result = NULL;

                assert(backend_run(m->backend_head, &result) == 0);
                backend_finish(m, m->backend_head, 0, result);
        }
        assert(!m->runtime_log_incomplete);
}

static void submit_authentication(Manager *m) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *parameters = NULL;

        assert(sd_json_buildo(&parameters,
                             SD_JSON_BUILD_PAIR_STRING("user", "test-user"),
                             SD_JSON_BUILD_PAIR_UNSIGNED("uid", getuid()),
                             SD_JSON_BUILD_PAIR_STRING("pamService", "platformd-verify"),
                             SD_JSON_BUILD_PAIR_STRING("tty", ""),
                             SD_JSON_BUILD_PAIR_STRING("remoteHost", ""),
                             SD_JSON_BUILD_PAIR_STRING("phase", "verify"),
                             SD_JSON_BUILD_PAIR_STRING("declaredMethod", "platformd-verify"),
                             SD_JSON_BUILD_PAIR_STRING("result", "success"),
                             SD_JSON_BUILD_PAIR_STRING("sessionId", "test-session")) >= 0);
        assert(vl_submit_auth_event(NULL, parameters, 0, m) == 0);
        assert(m->events && m->events->qualifies_for_freshness);
}

static FILE *fixture_fopen(const char *path, const char *mode) {
        static char value[] = "0000000000000000000000000000000000000000000000000000000000000000\n";
        const char *prefix = "/sys/class/tpm/tpm0/pcr-sha256/";

        if (strncmp(path, prefix, strlen(prefix)) == 0)
                return fmemopen(value, sizeof value - 1, "r");
        return fopen(path, mode);
}

static void dispatch_at(Manager *m, uint64_t expected) {
        uint64_t due;

        assert(sd_event_source_get_time(m->lock_timer, &due) >= 0 && due == expected);
        m->lock_timer = sd_event_source_unref(m->lock_timer);
        dispatch_lock_changes(m, due);
        drain(m);
}

static void test_lock_changes(Manager *m, sd_json_variant *parameters, const char *key, const char *nonce) {
        TrackedSession second = { .id = "second" };
        TrackedSession first = { .id = "test-session", .next = &second };
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *token = NULL, *report = NULL;
        sd_json_variant *result, *summaries, *last, *record = NULL;
        uint64_t deadline, start;
        unsigned before = extensions;

        assert(sd_event_new(&m->event) >= 0);
        assert(setenv("PLATFORMD_TRUST_TEST_SESSION", "1", 1) == 0);
        m->sessions = &first;
        start = now_boottime();
        for (unsigned i = 0; i < 4096; i++) {
                if (i % 1024 == 0)
                        submit_authentication(m);
                note_lock_change(m, &first, i % 2 == 0);
                assert(first.state.lock_state == (i % 2 == 0));
                assert(seconds_since_verify(&first) < 0);
        }
        assert(first.lock_changes == 4096 && first.lock_due >= start + 1000000);
        assert(m->n_events == 4 && !m->runtime_log_incomplete);
        drain(m);
        assert(extensions == before + 4 && m->n_runtime == 4);
        assert(sd_event_run(m->event, 3000000) > 0);
        drain(m);
        assert(extensions == before + 5 && m->n_runtime_locks == 1);
        deadline = m->next_lock;
        assert(deadline > start + UINT64_C(60000000));
        assert(first.next_lock == deadline + UINT64_C(240000000));
        note_lock_change(m, &second, 1);
        for (unsigned i = 0; i < 4097; i++)
                note_lock_change(m, &first, i % 2 == 0);
        dispatch_at(m, deadline);
        assert(extensions == before + 6 && first.lock_changes == 4097 && !second.lock_changes);
        dispatch_at(m, deadline + UINT64_C(240000000));
        assert(!m->lock_timer && !m->runtime_log_incomplete);
        assert(extensions == before + 7 && m->n_runtime == 7 && m->n_runtime_locks == 3);
        assert(m->n_events == 4);
        for (AuthEvent *e = m->events; e; e = e->next)
                assert(e->qualifies_for_freshness && streq(e->session, first.id));
        assert(sd_json_parse(m->runtime_tail->desc, 0, &record, NULL, NULL) >= 0);
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(
                        sd_json_variant_by_key(record, "payload"), "lockState")), "locked"));
        sd_json_variant_unref(record);
        assert(vl_get_runtime_log_run(NULL, NULL, 0, m) >= 0);
        result = sd_json_variant_by_key(m->backend_result, "parameters");
        assert(sd_json_variant_boolean(sd_json_variant_by_key(result, "complete")));
        summaries = sd_json_variant_by_key(result, "lockSummaries");
        assert(sd_json_variant_elements(summaries) == 3);
        last = sd_json_variant_by_index(summaries, 0);
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(last, "changes")) == 4096);
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(last, "lockState")), "unlocked"));
        assert(sd_json_variant_boolean(sd_json_variant_by_key(last, "freshnessInvalidated")));
        last = sd_json_variant_by_index(summaries, 2);
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(last, "changes")) == 4097);
        assert(streq(sd_json_variant_string(sd_json_variant_by_key(last, "lockState")), "locked"));
        assert(sd_json_variant_boolean(sd_json_variant_by_key(last, "measurementQueued")));
        m->backend_result = sd_json_variant_unref(m->backend_result);

        assert(vl_get_attestation_token_run(NULL, parameters, 0, m) >= 0);
        result = sd_json_variant_by_key(m->backend_result, "parameters");
        assert(result);
        assert(sd_json_parse(sd_json_variant_string(sd_json_variant_by_key(result, "eat")),
                             0, &token, NULL, NULL) >= 0);
        assert(attestation_verify(token, key, nonce, &report) == 0);
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(report, "retainedEvents")) == 7);
        assert(sd_json_variant_boolean(sd_json_variant_by_key(report, "runtimeReplayVerified")));
        assert(sd_json_variant_boolean(sd_json_variant_by_key(report, "nvSignatureVerified")));
        assert(extensions == before + 7);
        while (m->events) {
                AuthEvent *e = m->events;
                m->events = e->next;
                auth_event_free(e);
        }
        while (m->runtime_log) {
                RuntimeEvent *e = m->runtime_log;
                m->runtime_log = e->next;
                runtime_event_free(e);
        }
        m->sessions = NULL;
        sd_event_unref(m->event);
}

int main(int argc, char **argv) {
        static const uint8_t nonce[32] = { 0x17, 0x2a };
        Manager manager = {};
        BackendRequest *request;
        sd_json_variant *result = NULL, *parameters = NULL, *token = NULL, *report = NULL;
        uint8_t *ak = NULL, *quote = NULL, *signature = NULL, before[32], after[32];
        size_t ak_size, quote_size, signature_size;
        char *key_hex, *nonce_hex;
        const char *tcti = getenv("TSS2_TCTI");
        int expected, r;

        assert(tcti && strncmp(tcti, "swtpm:path=/tmp/", 16) == 0);
        assert(argc == 2);
        assert(strcmp(argv[1], "missing") == 0 || strcmp(argv[1], "valid") == 0);
        expected = strcmp(argv[1], "missing") == 0 ? -ENOENT : 0;
        manager_instance = &manager;
        request = calloc(1, sizeof *request);
        assert(request);
        manager.backend_head = manager.backend_tail = request;
        assert(backend_run(request, &result) == expected);
        backend_finish(&manager, request, expected, result);
        sd_json_variant_unref(result);
        assert(!manager.events && !manager.runtime_log && manager.n_runtime == 0);
        if (expected < 0) {
                assert(manager.runtime_log_incomplete);
                assert(attest_nv_read(before) == -ENOENT);
                return 0;
        }
        assert(!manager.runtime_log_incomplete);
        assert(attest_nv_read(before) == 0);
        assert(attest_quote(nonce, sizeof nonce, &ak, &ak_size, &quote, &quote_size,
                            &signature, &signature_size) == 0);
        key_hex = hex_encode(ak, ak_size);
        nonce_hex = hex_encode(nonce, sizeof nonce);
        assert(key_hex && nonce_hex);
        assert(sd_json_buildo(&parameters, SD_JSON_BUILD_PAIR_STRING("nonceHex", nonce_hex)) >= 0);
        assert(vl_get_attestation_token_run(NULL, parameters, 0, &manager) >= 0);
        result = sd_json_variant_by_key(manager.backend_result, "parameters");
        assert(result);
        assert(sd_json_parse(sd_json_variant_string(sd_json_variant_by_key(result, "eat")),
                             0, &token, NULL, NULL) >= 0);
        r = attestation_verify(token, key_hex, nonce_hex, &report);
        if (r < 0) {
                fprintf(stderr, "Attestation verification failed: %s\n", strerror(-r));
                sd_json_variant_dump(token, SD_JSON_FORMAT_PRETTY, stderr, NULL);
        }
        assert(r == 0);
        assert(sd_json_variant_boolean(sd_json_variant_by_key(report, "nvSignatureVerified")));
        assert(sd_json_variant_boolean(sd_json_variant_by_key(report, "runtimeReplayVerified")));
        assert(sd_json_variant_unsigned(sd_json_variant_by_key(report, "retainedEvents")) == 0);
        assert(attest_nv_read(after) == 0 && memcmp(before, after, sizeof before) == 0);
        assert(!manager.events && !manager.runtime_log && manager.n_runtime == 0);
        manager.backend_result = sd_json_variant_unref(manager.backend_result);
        test_lock_changes(&manager, parameters, key_hex, nonce_hex);
        sd_json_variant_unref(parameters);
        sd_json_variant_unref(token);
        sd_json_variant_unref(report);
        sd_json_variant_unref(manager.backend_result);
        free(key_hex);
        free(nonce_hex);
        free(ak);
        free(quote);
        free(signature);
        return 0;
}
