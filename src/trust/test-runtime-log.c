/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>

#include <openssl/evp.h>

#define main trustd_main
#include "trustd.c"
#undef main

static uint8_t nv_value[32];
static bool read_error, extend_error, corrupt_extend;
static unsigned extensions, preparations, reads;
static int prepare_error;

int __wrap_attest_nv_prepare(void) {
        preparations++;
        return prepare_error;
}

int __wrap_attest_nv_read(uint8_t ret[32]) {
        reads++;
        if (read_error)
                return -EIO;
        memcpy(ret, nv_value, 32);
        return 0;
}

int __wrap_attest_nv_extend(const uint8_t *data, size_t size, uint8_t ret[32]) {
        uint8_t input[64];

        assert(size == 32);
        if (extend_error)
                return -EIO;
        memcpy(input, nv_value, 32);
        memcpy(input + 32, data, 32);
        assert(EVP_Q_digest(NULL, "SHA256", NULL, input, sizeof input, nv_value, NULL) == 1);
        if (corrupt_extend)
                nv_value[0] ^= 1;
        memcpy(ret, nv_value, 32);
        extensions++;
        return 0;
}

static void complete(Manager *m, BackendRequest *request, int expected) {
        sd_json_variant *result = NULL;

        m->backend_head = m->backend_tail = request;
        assert(backend_run(request, &result) == expected);
        backend_finish(m, request, expected, result);
        sd_json_variant_unref(result);
        assert(!m->backend_head && !m->backend_tail);
}

static void append(Manager *m, unsigned sequence, int expected) {
        RuntimeTimestamp timestamp = {
                .boot_id = SD_ID128_MAKE(01,23,45,67,89,ab,cd,ef,01,23,45,67,89,ab,cd,ef),
                .boottime_usec = 1000 + sequence,
                .realtime_usec = 2000 + sequence,
        };
        sd_json_variant *payload = NULL;
        BackendRequest *request = calloc(1, sizeof *request);

        assert(request);
        request->event = calloc(1, sizeof *request->event);
        assert(request->event);
        assert(sd_json_buildo(&payload,
                             SD_JSON_BUILD_PAIR_STRING("sessionId", "test-session"),
                             SD_JSON_BUILD_PAIR_STRING("lockState", "unknown"),
                             SD_JSON_BUILD_PAIR_BOOLEAN("freshnessInvalidated", true),
                             SD_JSON_BUILD_PAIR_UNSIGNED("sequence", sequence)) >= 0);
        assert(runtime_event_format(&timestamp, "lock-state", "org.freedesktop.login1.Session.LockedHint",
                                    "observed", payload, &request->event->desc) == 0);
        request->event->when = timestamp.realtime_usec;
        sd_json_variant_unref(payload);
        complete(m, request, expected);
}

static void clear(Manager *m) {
        while (m->runtime_log) {
                RuntimeEvent *event = m->runtime_log;

                m->runtime_log = event->next;
                free(event->desc);
                free(event);
        }
        sd_json_variant_unref(m->backend_result);
        *m = (Manager) {};
}

static void check_log(Manager *m, bool complete_log) {
        sd_json_variant *reply, *events;
        uint8_t value[32];
        uint8_t *baseline = NULL;
        size_t size;

        m->backend_result = sd_json_variant_unref(m->backend_result);
        assert(vl_get_runtime_log_run(NULL, NULL, 0, m) >= 0);
        reply = sd_json_variant_by_key(m->backend_result, "parameters");
        assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(reply, "format")), RUNTIME_LOG_FORMAT) == 0);
        assert(sd_json_variant_boolean(sd_json_variant_by_key(reply, "complete")) == complete_log);
        events = sd_json_variant_by_key(reply, "events");
        assert(sd_json_variant_elements(events) == m->n_runtime);
        assert(hex_decode(m->baseline_runtime, &baseline, &size) == 0 && size == 32);
        memcpy(value, baseline, 32);
        free(baseline);
        for (size_t i = 0; i < sd_json_variant_elements(events); i++) {
                sd_json_variant *event = sd_json_variant_by_index(events, i), *record = NULL;
                const char *text = sd_json_variant_string(sd_json_variant_by_key(event, "description"));

                assert(sd_json_parse(text, 0, &record, NULL, NULL) >= 0);
                assert(sd_json_variant_unsigned(sd_json_variant_by_key(record, "realtimeUSec")) ==
                       sd_json_variant_unsigned(sd_json_variant_by_key(event, "realtimeUSec")));
                assert(runtime_event_replay(value, text, value) == 0);
                sd_json_variant_unref(record);
        }
        if (complete_log)
                assert(memcmp(value, nv_value, 32) == 0);
}

static void test_lock_capacity(void) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *payload = NULL;
        BackendRequest active = { .worker = (Worker *) (uintptr_t) 1 };
        RuntimeEvent head = {};
        Manager m = { .backend_head = &active, .backend_tail = &active, .runtime_log = &head };
        TrackedSession session = { .id = "test-session", .state.lock_state = 1 };

        manager_instance = &m;
        m.n_runtime = RUNTIME_LOG_MAX;
        session.lock_changes = 8;
        finish_lock_summary(&m, &session, true);
        assert(!active.next && !m.runtime_log_incomplete);
        assert(m.n_lock_summaries == 1 && !m.lock_summaries[0].queued);
        assert(m.lock_summaries[0].changes == 8 && m.lock_summaries[0].state == 1);

        m.n_runtime = m.n_runtime_locks = LOCK_RECORDS_MAX;
        assert(runtime_event_queue(&m, "lock", 1, true, NULL) == -EBUSY);
        head.lock = true;
        assert(runtime_event_queue(&m, "lock", 1, true, NULL) >= 0);
        backend_free(active.next);
        active.next = NULL;
        m.backend_tail = &active;
        head.lock = false;
        m.n_runtime_locks = 0;
        m.n_runtime = RUNTIME_LOG_MAX - 1;
        assert(runtime_event_queue(&m, "authentication", 2, false, NULL) >= 0);
        assert(runtime_event_queue(&m, "lock", 3, true, NULL) == -EBUSY);
        m.n_runtime = 0;
        assert(runtime_event_queue(&m, "lock", 4, true, NULL) >= 0);
        assert(runtime_event_queue(&m, "lock", 5, true, NULL) == -EBUSY);

        /* The active request and the first authentication occupy two of the 64 slots. */
        for (unsigned i = 2; i < 64; i++)
                assert(runtime_event_queue(&m, "authentication", i + 4, false, NULL) >= 0);
        assert(runtime_event_queue(&m, "authentication", 100, false, NULL) == -EBUSY);
        assert(!m.runtime_log_incomplete);
        while (active.next) {
                BackendRequest *q = active.next;
                active.next = q->next;
                backend_free(q);
        }
        m.backend_tail = &active;
        for (unsigned i = 1; i < 48; i++)
                assert(runtime_event_queue(&m, "authentication", i, false, NULL) >= 0);
        session.lock_changes = 10;
        finish_lock_summary(&m, &session, true);
        assert(!m.lock_summaries[1].queued && !m.runtime_log_incomplete);

        for (unsigned i = 48; i < 64; i++)
                assert(runtime_event_queue(&m, "authentication", i, false, NULL) >= 0);
        session.lock_changes = 1;
        finish_lock_summary(&m, &session, true);
        assert(!m.lock_summaries[2].queued && !m.runtime_log_incomplete);
        assert(sd_json_buildo(&payload, SD_JSON_BUILD_PAIR_STRING("sessionId", session.id)) >= 0);
        assert(!record_runtime_event(&m, NULL, "authentication", "io.platformd.Trust.SubmitAuthEvent",
                                     "declared", payload));
        assert(m.runtime_log_incomplete);

        while (active.next) {
                BackendRequest *q = active.next;
                active.next = q->next;
                backend_free(q);
        }
}

int main(void) {
        Manager manager = {};
        BackendRequest *request;
        unsigned before;

        test_lock_capacity();
        manager_instance = &manager;
        memset(nv_value, 0xa5, sizeof nv_value);
        request = calloc(1, sizeof *request);
        assert(request);
        complete(&manager, request, 0);
        assert(extensions == 0 && preparations == 1);
        assert(!manager.events && !manager.runtime_log && manager.n_runtime == 0);
        check_log(&manager, true);
        for (unsigned i = 0; i < RUNTIME_LOG_MAX + 3; i++)
                append(&manager, i, 0);
        assert(manager.n_runtime == RUNTIME_LOG_MAX);
        assert(preparations == 1);
        check_log(&manager, true);

        before = extensions;
        nv_value[0] ^= 1;
        append(&manager, 2000, -ESTALE);
        assert(manager.runtime_log_incomplete && extensions == before);
        check_log(&manager, false);
        clear(&manager);

        request = calloc(1, sizeof *request);
        assert(request);
        complete(&manager, request, 0);
        assert(preparations == 2);
        check_log(&manager, true);
        read_error = true;
        append(&manager, 2001, -EIO);
        read_error = false;
        assert(manager.runtime_log_incomplete);
        extend_error = true;
        append(&manager, 2002, -EIO);
        extend_error = false;
        corrupt_extend = true;
        append(&manager, 2003, -ESTALE);
        corrupt_extend = false;
        check_log(&manager, false);
        clear(&manager);

        const int errors[] = { -ENOENT, -EKEYREJECTED, -EACCES, -EIO };
        for (size_t i = 0; i < sizeof errors / sizeof errors[0]; i++) {
                sd_json_variant *error;

                prepare_error = errors[i];
                before = reads;
                request = calloc(1, sizeof *request);
                assert(request);
                complete(&manager, request, errors[i]);
                assert(reads == before && manager.runtime_log_incomplete);
                assert(!manager.events && !manager.runtime_log && manager.n_runtime == 0);
                assert(vl_get_attestation_token_run(NULL, NULL, 0, &manager) >= 0);
                error = sd_json_variant_by_key(manager.backend_result, "error");
                assert(strcmp(sd_json_variant_string(error), "io.platformd.Trust.AttestationFailed") == 0);
                clear(&manager);
        }
        return 0;
}
