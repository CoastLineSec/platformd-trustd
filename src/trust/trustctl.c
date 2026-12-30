/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Inspect and provision platformd-trustd state. */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <systemd/sd-json.h>
#include <systemd/sd-login.h>
#include <systemd/sd-varlink.h>

#include "pe.h"
#include "attestation-appraise.h"
#include "attestation-verify.h"
#include "attestation-request.h"
#include "enrollment.h"
#include "endorsement.h"

#define SYSTEMD_MEASURE "/usr/lib/systemd/systemd-measure"

#define streq(a, b) (strcmp((a), (b)) == 0)
#define _cleanup_(f) __attribute__((cleanup(f)))
static inline void freep(void *p) { free(*(void **) p); }
#define _cleanup_free_ _cleanup_(freep)

static const char *jstr(sd_json_variant *v, const char *key) {
        sd_json_variant *m = v ? sd_json_variant_by_key(v, key) : NULL;
        return m && sd_json_variant_is_string(m) ? sd_json_variant_string(m) : "";
}

static int jbool(sd_json_variant *v, const char *key) {
        sd_json_variant *m = v ? sd_json_variant_by_key(v, key) : NULL;
        return m && sd_json_variant_is_boolean(m) && sd_json_variant_boolean(m);
}

static uint64_t juint(sd_json_variant *v, const char *key) {
        sd_json_variant *m = v ? sd_json_variant_by_key(v, key) : NULL;
        return m && sd_json_variant_is_unsigned(m) ? sd_json_variant_unsigned(m) : 0;
}

static int64_t jint(sd_json_variant *v, const char *key) {
        sd_json_variant *m = v ? sd_json_variant_by_key(v, key) : NULL;
        return m ? sd_json_variant_integer(m) : 0;
}

static sd_varlink *connect_trustd(void) {
        _cleanup_free_ char *addr = NULL;
        const char *sock = getenv("PLATFORMD_TRUST_SOCKET");
        const char *dir = getenv("PLATFORMD_TRUSTD_RUNTIME");
        sd_varlink *link = NULL;

        /* Accept either an explicit socket path or a runtime directory. */
        if (sock && *sock) {
                if (!(addr = strdup(sock)))
                        return NULL;
        } else if (asprintf(&addr, "%s/io.platformd.Trust",
                            dir && *dir ? dir : "/run/platformd-trustd") < 0)
                return NULL;
        if (sd_varlink_connect_address(&link, addr) < 0) {
                fprintf(stderr, "trustctl: no platform-authentication authority is running (%s)\n", addr);
                return NULL;
        }
        return link;
}

static int call(sd_varlink *link, const char *method, sd_json_variant *params, sd_json_variant **ret) {
        sd_json_variant *reply = NULL;
        const char *err = NULL;
        int r;

        r = sd_varlink_call(link, method, params, &reply, &err);
        if (r < 0) {
                fprintf(stderr, "trustctl: call failed: %s\n", strerror(-r));
                return r;
        }
        if (err) {
                if (streq(err, "io.platformd.Trust.PermissionDenied")) {
                        if (streq(method, "io.platformd.Trust.GetRuntimeLog"))
                                fprintf(stderr, "trustctl: Permission denied: reading the runtime log requires UID 0.\n");
                        else
                                fprintf(stderr, "trustctl: Permission denied: %s\n", method);
                        return -EACCES;
                }
                if (streq(err, "io.platformd.Trust.NoSuchSession")) {
                        fprintf(stderr, "trustctl: Session not found.\n");
                        return -ENXIO;
                }
                fprintf(stderr, "trustctl: %s\n", err);
                return -EIO;
        }
        if (ret)
                *ret = sd_json_variant_ref(reply);
        return 0;
}

static void print_session(const char *id, sd_json_variant *s) {
        printf("Session %s:\n", id);
        printf("  user:      %s (uid %" PRIu64 ")\n", jstr(s, "user"), juint(s, "uid"));
        printf("  identity:  %s (%s)\n", jbool(s, "userVerified") ? "verified" : "declared", jstr(s, "userSource"));
        printf("  seat:      %-8s type=%s class=%s\n", jstr(s, "seat"), jstr(s, "type"), jstr(s, "class"));
        printf("  state:     %-8s active=%s remote=%s\n", jstr(s, "state"),
               jbool(s, "active") ? "yes" : "no", jbool(s, "remote") ? "yes" : "no");
        printf("  lock:      %s\n", jstr(s, "lockState"));
        if (jint(s, "secondsSinceVerification") < 0)
                printf("  verified:  no record\n");
        else
                printf("  verified:  %llds ago (%s, %s)\n",
                       (long long) jint(s, "secondsSinceVerification"),
                       jstr(s, "verificationSource"),
                       jstr(s, "verificationQuality"));
        if (*jstr(s, "tty"))
                printf("  tty:       %s\n", jstr(s, "tty"));
        printf("  leader:    %" PRIu64 "\n", juint(s, "leader"));
        printf("  evidence:  %s\n", jstr(s, "evidenceQuality"));
}

static int cmd_status(void) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *boot = NULL, *sess = NULL, *params = NULL;
        _cleanup_free_ char *mysession = NULL;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.GetBootEvidence", NULL, &boot) < 0)
                return EXIT_FAILURE;

        printf("Boot:\n");
        printf("  machine:   %s\n", jstr(boot, "machineId"));
        printf("  boot:      %s\n", jstr(boot, "bootId"));
        printf("  os:        %s\n", jstr(boot, "osName"));
        printf("  firmware:  %s   secure-boot=%s   tpm=%s\n", jstr(boot, "firmware"),
               jstr(boot, "secureBoot"), jbool(boot, "tpmPresent") ? "present" : "absent");
        printf("  measured:  boot PCRs %s\n", jbool(boot, "measuredBootAvailable") ? "available" : "unavailable");
        printf("  evidence:  %s\n", jstr(boot, "evidenceQuality"));

        if (sd_pid_get_session(0, &mysession) < 0) {
                printf("\nSession:     none; this process is not in a logind session\n");
                return EXIT_SUCCESS;
        }
        if (sd_json_buildo(&params, SD_JSON_BUILD_PAIR_STRING("sessionId", mysession)) < 0)
                return EXIT_FAILURE;
        int r = call(link, "io.platformd.Trust.GetSessionTrust", params, &sess);
        if (r < 0)
                return r == -ENXIO ? EXIT_SUCCESS : EXIT_FAILURE;
        printf("\n");
        print_session(mysession, sd_json_variant_by_key(sess, "session"));
        return EXIT_SUCCESS;
}

static int cmd_list_sessions(void) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL;
        sd_json_variant *arr;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.ListSessions", NULL, &reply) < 0)
                return EXIT_FAILURE;

        printf("%-12s %-12s %-6s %-8s %-8s %s\n", "SESSION", "USER", "SEAT", "TYPE", "STATE", "ACTIVE");
        arr = sd_json_variant_by_key(reply, "sessions");
        for (size_t i = 0, n = arr ? sd_json_variant_elements(arr) : 0; i < n; i++) {
                sd_json_variant *s = sd_json_variant_by_index(arr, i);
                printf("%-12s %-12s %-6s %-8s %-8s %s\n",
                       jstr(s, "id"), jstr(s, "user"), jstr(s, "seat"), jstr(s, "type"),
                       jstr(s, "state"), jbool(s, "active") ? "yes" : "no");
        }
        return EXIT_SUCCESS;
}

static int cmd_session(const char *id) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *sess = NULL, *params = NULL;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (sd_json_buildo(&params, SD_JSON_BUILD_PAIR("sessionId", SD_JSON_BUILD_STRING(id))) < 0)
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.GetSessionTrust", params, &sess) < 0)
                return EXIT_FAILURE;
        print_session(id, sd_json_variant_by_key(sess, "session"));
        return EXIT_SUCCESS;
}

static int cmd_explain(const char *policy, const char *session) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL, *params = NULL;
        sd_json_variant *r;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (sd_json_buildo(&params,
                        SD_JSON_BUILD_PAIR("policy", SD_JSON_BUILD_STRING(policy)),
                        SD_JSON_BUILD_PAIR("sessionId", SD_JSON_BUILD_STRING(session))) < 0)
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.EvaluatePolicy", params, &reply) < 0)
                return EXIT_FAILURE;

        r = sd_json_variant_by_key(reply, "result");
        printf("policy:    %s\n", jstr(r, "policyId"));
        printf("session:   %s\n", jstr(r, "sessionId"));
        printf("result:    %s\n", jstr(r, "result"));
        printf("code:      %s\n", jstr(r, "reasonCode"));
        printf("reason:    %s\n", jstr(r, "reason"));
        if (*jstr(r, "verificationSource"))
                printf("source:    %s\n", jstr(r, "verificationSource"));
        printf("window:    %" PRIu64 "s\n", juint(r, "windowSec"));
        /* A satisfied policy is the only successful result. */
        return streq(jstr(r, "result"), "policy-satisfied") ? EXIT_SUCCESS : EXIT_FAILURE;
}

static int cmd_events(void) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL;
        sd_json_variant *arr;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.ListAuthEvents", NULL, &reply) < 0)
                return EXIT_FAILURE;

        printf("%-20s %-10s %-10s %-14s %-9s %-5s %s\n",
               "WHEN", "SESSION", "USER", "SERVICE", "RESULT", "FRESH", "METHOD");
        arr = sd_json_variant_by_key(reply, "events");
        for (size_t i = 0, n = arr ? sd_json_variant_elements(arr) : 0; i < n; i++) {
                sd_json_variant *e = sd_json_variant_by_index(arr, i);
                uint64_t us = juint(e, "realtimeUSec");
                char when[24] = "-";

                if (us) {
                        time_t t = (time_t) (us / 1000000);
                        struct tm tm;
                        if (localtime_r(&t, &tm))
                                strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", &tm);
                }
                printf("%-20s %-10s %-10s %-14s %-9s %-5s %s\n",
                       when,
                       jstr(e, "sessionId"),
                       jstr(e, "user"),
                       jstr(e, "pamService"),
                       jstr(e, "result"),
                       jbool(e, "qualifiesForFreshness") ? "yes" : "no",
                       jstr(e, "declaredMethod"));
        }
        return EXIT_SUCCESS;
}

static int cmd_runtime_log(void) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL;
        sd_json_variant *arr;
        size_t n;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.GetRuntimeLog", NULL, &reply) < 0)
                return EXIT_FAILURE;

        printf("runtime auth log (extend-only NV %s)\n"
               "  baseline %s\n"
               "  current  %s\n"
               "  complete %s\n",
               jstr(reply, "nvIndex"), jstr(reply, "baseline"), jstr(reply, "current"),
               jbool(reply, "complete") ? "yes" : "no");
        arr = sd_json_variant_by_key(reply, "events");
        n = arr ? sd_json_variant_elements(arr) : 0;
        if (n == 0)
                printf("  (no runtime events measured yet)\n");
        for (size_t i = 0; i < n; i++) {
                sd_json_variant *e = sd_json_variant_by_index(arr, i);
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *record = NULL;
                uint64_t us = juint(e, "realtimeUSec");
                char when[16] = "-";

                if (us) {
                        time_t t = (time_t) (us / 1000000);
                        struct tm tm;
                        if (localtime_r(&t, &tm))
                                strftime(when, sizeof when, "%H:%M:%S", &tm);
                }
                if (sd_json_parse(jstr(e, "description"), 0, &record, NULL, NULL) >= 0 &&
                    streq(jstr(record, "format"), "io.platformd.Trust.RuntimeEvent.v2"))
                        printf("  %s  %-16s %-16s %.16s...\n", when, jstr(record, "type"),
                               jstr(sd_json_variant_by_key(record, "payload"), "sessionId"), jstr(e, "digest"));
                else
                        printf("  %s  %-40s %.16s...\n", when, jstr(e, "description"), jstr(e, "digest"));
        }
        arr = sd_json_variant_by_key(reply, "lockSummaries");
        n = sd_json_variant_elements(arr);
        if (n > 0)
                printf("Local lock summaries (not measured):\n");
        for (size_t i = 0; i < n; i++) {
                sd_json_variant *s = sd_json_variant_by_index(arr, i);

                printf("  %-16s changes=%" PRIu64 " state=%s invalidated=%s measurement-queued=%s\n",
                       jstr(s, "sessionId"), juint(s, "changes"), jstr(s, "lockState"),
                       jbool(s, "freshnessInvalidated") ? "yes" : "no",
                       jbool(s, "measurementQueued") ? "yes" : "no");
        }
        return EXIT_SUCCESS;
}

static int cmd_pcrs(void) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL;
        sd_json_variant *arr;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.GetMeasuredBoot", NULL, &reply) < 0)
                return EXIT_FAILURE;
        if (!jbool(reply, "available")) {
                printf("no TPM PCR bank available\n");
                return EXIT_SUCCESS;
        }
        printf("PCR bank: %s   event log: %s   boot: %s\n", jstr(reply, "pcrBank"),
               jbool(reply, "eventLogPresent") ? "present" : "absent", jstr(reply, "bootQuality"));
        arr = sd_json_variant_by_key(reply, "pcrs");
        for (size_t i = 0, n = arr ? sd_json_variant_elements(arr) : 0; i < n; i++) {
                sd_json_variant *p = sd_json_variant_by_index(arr, i);
                printf("  PCR %2lld  %s\n", (long long) jint(p, "index"), jstr(p, "sha256"));
        }
        return EXIT_SUCCESS;
}

static int cmd_attest(const char *nonce_arg) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL, *params = NULL;
        char generated[65];
        const char *nonce = nonce_arg, *ev;

        if (!nonce) {
                uint8_t rnd[32];
                FILE *f = fopen("/dev/urandom", "re");
                size_t n = f ? fread(rnd, 1, sizeof rnd, f) : 0;
                if (f)
                        fclose(f);
                if (n != sizeof rnd) {
                        fprintf(stderr, "trustctl: cannot generate a nonce\n");
                        return EXIT_FAILURE;
                }
                for (size_t i = 0; i < sizeof rnd; i++)
                        snprintf(generated + 2 * i, 3, "%02x", rnd[i]);
                nonce = generated;
                printf("nonce:     %s (generated)\n", nonce);
        }
        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (sd_json_buildo(&params, SD_JSON_BUILD_PAIR("nonceHex", SD_JSON_BUILD_STRING(nonce))) < 0)
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.Attest", params, &reply) < 0)
                return EXIT_FAILURE;

        printf("ak-public: %s\n", jstr(reply, "akPublicHex"));
        printf("quoted:    %s\n", jstr(reply, "quotedHex"));
        printf("signature: %s\n", jstr(reply, "signatureHex"));
        printf("pcr-bank:  %s   (%s)\n", jstr(reply, "pcrBank"), jstr(reply, "evidenceQuality"));
        ev = jstr(reply, "eventLogHex");
        printf("event-log: %s\n", *ev ? "included" : "unavailable");
        return EXIT_SUCCESS;
}

static int cmd_attest_token(const char *nonce_arg) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL, *params = NULL;
        char generated[65];
        const char *nonce = nonce_arg;

        if (!nonce) {
                uint8_t rnd[32];
                FILE *f = fopen("/dev/urandom", "re");
                size_t n = f ? fread(rnd, 1, sizeof rnd, f) : 0;
                if (f)
                        fclose(f);
                if (n != sizeof rnd) {
                        fprintf(stderr, "trustctl: cannot generate a nonce\n");
                        return EXIT_FAILURE;
                }
                for (size_t i = 0; i < sizeof rnd; i++)
                        snprintf(generated + 2 * i, 3, "%02x", rnd[i]);
                nonce = generated;
        }
        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (sd_json_buildo(&params, SD_JSON_BUILD_PAIR("nonceHex", SD_JSON_BUILD_STRING(nonce))) < 0)
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.GetAttestationToken", params, &reply) < 0)
                return EXIT_FAILURE;
        printf("%s\n", jstr(reply, "eat"));
        return EXIT_SUCCESS;
}

static int read_attestation_file_full(const char *path, size_t limit, bool private, char **ret) {
        _cleanup_free_ char *buffer = NULL;
        struct stat st;
        size_t size = 0, offset = 0;
        int fd, r = 0;
        char extra = 0;
        ssize_t n;

        fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | (private ? O_NOFOLLOW : 0));
        if (fd < 0)
                return -errno;
        if (fstat(fd, &st) < 0) {
                r = -errno;
                goto finish;
        }
        if (!S_ISREG(st.st_mode) || st.st_size <= 0 || (uintmax_t) st.st_size > limit) {
                r = -EINVAL;
                goto finish;
        }
        if (private && (st.st_uid != geteuid() || (st.st_mode & 07777) != 0600 || st.st_nlink != 1)) {
                r = -EPERM;
                goto finish;
        }
        size = (size_t) st.st_size;
        buffer = malloc(size + 1);
        if (!buffer) {
                r = -ENOMEM;
                goto finish;
        }
        while (offset < size) {
                n = read(fd, buffer + offset, size - offset);
                if (n < 0 && errno == EINTR)
                        continue;
                if (n <= 0) {
                        r = n < 0 ? -errno : -EIO;
                        goto finish;
                }
                offset += (size_t) n;
        }
        do
                n = read(fd, &extra, 1);
        while (n < 0 && errno == EINTR);
        if (n != 0) {
                r = n < 0 ? -errno : -EFBIG;
                goto finish;
        }
        if (memchr(buffer, 0, size)) {
                r = -EBADMSG;
                goto finish;
        }
        buffer[size] = 0;
        *ret = buffer;
        buffer = NULL;
finish:
        if (private) {
                if (buffer)
                        explicit_bzero(buffer, size + 1);
                explicit_bzero(&extra, sizeof extra);
        }
        close(fd);
        return r;
}

static int read_attestation_file(const char *path, size_t limit, char **ret) {
        return read_attestation_file_full(path, limit, false, ret);
}

static char *strip_space(char *text) {
        char *end;

        while (isspace((unsigned char) *text))
                text++;
        end = text + strlen(text);
        while (end > text && isspace((unsigned char) end[-1]))
                *--end = 0;
        return text;
}

static int parse_lifetime(const char *text, uint64_t *ret) {
        uint64_t value = 0;

        if (!text || !*text)
                return -EINVAL;
        for (const char *p = text; *p; p++) {
                if (*p < '0' || *p > '9' || value > 600)
                        return -EINVAL;
                value = value * 10 + (unsigned) (*p - '0');
        }
        if (value == 0 || value > 600)
                return -EINVAL;
        *ret = value;
        return 0;
}

static int verify_endorsement_files(sd_json_variant *evidence, const char *anchor_path,
                                    const char *chain_path, const char *revocations_path,
                                    sd_json_variant **ret) {
        _cleanup_free_ char *anchor = NULL, *chain = NULL, *text = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *revocations = NULL;
        int r;

        r = read_attestation_file(anchor_path, 64U * 1024U, &anchor);
        if (r >= 0 && chain_path)
                r = read_attestation_file(chain_path, 1024U * 1024U, &chain);
        if (r >= 0)
                r = read_attestation_file(revocations_path, 1024U * 1024U, &text);
        if (r >= 0)
                r = sd_json_parse(text, 0, &revocations, NULL, NULL);
        if (r >= 0)
                r = endorsement_verify(evidence, anchor, chain, revocations, ret);
        return r;
}

static int cmd_enrollment(const char *command, int argc, char **argv) {
        enum {
                STATE, EK, LIFETIME, REQUEST_ID, RESPONSE, REQUEST, TOKEN, REFERENCE, PHASE, DECLARED,
                ANCHOR, CHAIN, REVOCATIONS, _OPTION_MAX,
        };
        static const char * const names[] = {
                "--state-dir=", "--endorsement-key=", "--lifetime=", "--request-id=", "--response=",
                "--request=", "--token=", "--reference=", "--phase=", "--allow-root-declared-authentication",
                "--trust-anchor=", "--certificate-chain=", "--revocations=",
        };
        const char *options[_OPTION_MAX] = {}, *argument = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *input = NULL, *reference = NULL, *request = NULL, *report = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *endorsement = NULL;
        _cleanup_free_ char *text = NULL, *key = NULL, *reference_text = NULL, *output = NULL;
        char *response = NULL;
        Enrollment *enrollment = NULL;
        unsigned allowed = 1U << STATE, required, seen = 0;
        uint64_t lifetime = 0;
        int r = -EINVAL;

        if (streq(command, "enrollment-begin"))
                allowed |= (1U << EK) | (1U << LIFETIME) | (1U << ANCHOR) | (1U << CHAIN) | (1U << REVOCATIONS);
        else if (streq(command, "verify-endorsement"))
                allowed = (1U << ANCHOR) | (1U << CHAIN) | (1U << REVOCATIONS);
        else if (streq(command, "enrollment-complete"))
                allowed |= (1U << REQUEST_ID) | (1U << RESPONSE);
        else if (streq(command, "request-begin"))
                allowed |= (1U << REQUEST) | (1U << LIFETIME);
        else if (streq(command, "request-cancel"))
                allowed |= 1U << REQUEST_ID;
        else if (streq(command, "request-complete"))
                allowed |= (1U << REQUEST_ID) | (1U << TOKEN) | (1U << REFERENCE) | (1U << PHASE) | (1U << DECLARED);
        else if (!streq(command, "enrollment-status") && !streq(command, "enrollment-revoke"))
                goto finish;
        for (int i = 0; i < argc; i++) {
                size_t j;

                if (argv[i][0] != '-' && !argument) {
                        argument = argv[i];
                        continue;
                }
                for (j = 0; j < _OPTION_MAX; j++) {
                        size_t n = strlen(names[j]);

                        if ((j == DECLARED ? streq(argv[i], names[j]) : strncmp(argv[i], names[j], n) == 0) &&
                            (allowed & (1U << j)) && !(seen & (1U << j))) {
                                options[j] = argv[i] + n;
                                if (j != DECLARED && !*options[j])
                                        goto finish;
                                seen |= 1U << j;
                                break;
                        }
                }
                if (j == _OPTION_MAX)
                        goto finish;
        }
        required = allowed;
        if (streq(command, "enrollment-begin")) {
                if (seen & (1U << EK))
                        required = (1U << STATE) | (1U << LIFETIME) | (1U << EK);
                else
                        required = (1U << STATE) | (1U << LIFETIME) | (1U << ANCHOR) | (1U << REVOCATIONS) |
                                   (seen & (1U << CHAIN));
        } else if (streq(command, "verify-endorsement"))
                required = (1U << ANCHOR) | (1U << REVOCATIONS) | (seen & (1U << CHAIN));
        if (!argument || !*argument || seen != required)
                goto finish;
        if ((allowed & (1U << LIFETIME)) && parse_lifetime(options[LIFETIME], &lifetime) < 0)
                goto finish;

        if (streq(command, "enrollment-begin") || streq(command, "verify-endorsement")) {
                r = read_attestation_file(argument, 64U * 1024U, &text);
                if (r >= 0 && options[EK])
                        r = read_attestation_file(options[EK], 4096, &key);
                if (r >= 0)
                        r = sd_json_parse(text, 0, &input, NULL, NULL);
                if (r >= 0 && options[ANCHOR])
                        r = verify_endorsement_files(input, options[ANCHOR], options[CHAIN], options[REVOCATIONS], &endorsement);
                if (r >= 0) {
                        if (streq(command, "verify-endorsement"))
                                report = sd_json_variant_ref(endorsement);
                        else {
                                r = enrollment_begin(options[STATE], input, key ? strip_space(key) : jstr(input, "ekPublicHex"),
                                                     lifetime, &report);
                                if (r >= 0 && endorsement)
                                        r = sd_json_variant_merge_objectbo(&report,
                                                SD_JSON_BUILD_PAIR_VARIANT("endorsementVerification", endorsement));
                        }
                }
        } else if (streq(command, "enrollment-complete")) {
                r = read_attestation_file_full(options[RESPONSE], 256, true, &response);
                if (r >= 0)
                        r = enrollment_complete(options[STATE], argument, options[REQUEST_ID], strip_space(response), &report);
        } else if (streq(command, "enrollment-status"))
                r = enrollment_status(options[STATE], argument, &report);
        else if (streq(command, "enrollment-revoke"))
                r = enrollment_revoke(options[STATE], argument, &report);
        else if (streq(command, "request-begin")) {
                r = read_attestation_file(options[REQUEST], 4096, &text);
                if (r >= 0)
                        r = sd_json_parse(text, 0, &input, NULL, NULL);
                if (r >= 0)
                        r = enrollment_request_begin(options[STATE], argument, input, lifetime, &report);
        } else if (streq(command, "request-cancel"))
                r = enrollment_request_cancel(options[STATE], argument, options[REQUEST_ID]);
        else {
                r = enrollment_request_consume(options[STATE], argument, options[REQUEST_ID], &enrollment, &request);
                if (r >= 0)
                        r = read_attestation_file(options[TOKEN], ATTESTATION_TOKEN_SIZE_MAX, &text);
                if (r >= 0)
                        r = read_attestation_file(options[REFERENCE], ATTESTATION_REFERENCE_SIZE_MAX, &reference_text);
                if (r >= 0)
                        r = sd_json_parse(text, 0, &input, NULL, NULL);
                if (r >= 0)
                        r = sd_json_parse(reference_text, 0, &reference, NULL, NULL);
                if (r >= 0)
                        r = attestation_appraise_request(input, enrollment_attestation_key(enrollment), request, reference, options[PHASE], &report);
                if (r >= 0)
                        r = sd_json_variant_merge_objectbo(&report,
                                SD_JSON_BUILD_PAIR_STRING("keyId", argument),
                                SD_JSON_BUILD_PAIR_BOOLEAN("activeEnrollmentMatched", true),
                                SD_JSON_BUILD_PAIR_BOOLEAN("singleUseChallengeConsumed", true));
        }
finish:
        if (response) {
                explicit_bzero(response, strlen(response));
                free(response);
        }
        if (r >= 0 && enrollment) {
                r = sd_json_variant_format(report, SD_JSON_FORMAT_PRETTY | SD_JSON_FORMAT_NEWLINE, &output);
                if (r >= 0)
                        r = enrollment_request_validate(enrollment);
                if (r >= 0 && fputs(output, stdout) == EOF)
                        r = -EIO;
        } else if (r >= 0 && !streq(command, "request-cancel"))
                r = sd_json_variant_dump(report, SD_JSON_FORMAT_PRETTY | SD_JSON_FORMAT_NEWLINE, stdout, NULL);
        if (r >= 0 && fflush(stdout) != 0)
                r = -EIO;
        enrollment_release(enrollment);
        if (r < 0)
                fprintf(stderr, "trustctl: %s failed: %s\n", command, strerror(-r));
        return r < 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}

static int cmd_verify_attestation(int argc, char **argv) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *token = NULL, *report = NULL;
        _cleanup_free_ char *text = NULL, *key_text = NULL;
        const char *path = NULL, *key_path = NULL, *nonce = NULL;
        char *key, *end;
        int r;

        for (int i = 0; i < argc; i++)
                if (strncmp(argv[i], "--attestation-key=", 18) == 0 && !key_path)
                        key_path = argv[i] + 18;
                else if (strncmp(argv[i], "--nonce=", 8) == 0 && !nonce)
                        nonce = argv[i] + 8;
                else if (argv[i][0] != '-' && !path)
                        path = argv[i];
                else {
                        fprintf(stderr, "trustctl: unknown or repeated verification argument\n");
                        return EXIT_FAILURE;
                }
        if (!path || !key_path || !*key_path || !nonce || !*nonce) {
                fprintf(stderr, "trustctl: verification requires a token file, --attestation-key=FILE, and --nonce=HEX\n");
                return EXIT_FAILURE;
        }
        r = read_attestation_file(path, ATTESTATION_TOKEN_SIZE_MAX, &text);
        if (r < 0) {
                fprintf(stderr, "trustctl: cannot read attestation: %s\n", strerror(-r));
                return EXIT_FAILURE;
        }
        r = read_attestation_file(key_path, 4096, &key_text);
        if (r < 0) {
                fprintf(stderr, "trustctl: cannot read attestation key: %s\n", strerror(-r));
                return EXIT_FAILURE;
        }
        key = key_text;
        while (isspace((unsigned char) *key))
                key++;
        end = key + strlen(key);
        while (end > key && isspace((unsigned char) end[-1]))
                *--end = 0;
        r = sd_json_parse(text, 0, &token, NULL, NULL);
        if (r >= 0)
                r = attestation_verify(token, key, nonce, &report);
        if (r < 0) {
                fprintf(stderr, "trustctl: attestation verification failed: %s\n", strerror(-r));
                return EXIT_FAILURE;
        }
        r = sd_json_variant_dump(report, SD_JSON_FORMAT_PRETTY | SD_JSON_FORMAT_NEWLINE, stdout, NULL);
        if (r < 0 || fflush(stdout) != 0)
                return EXIT_FAILURE;
        return EXIT_SUCCESS;
}

static int cmd_appraise_attestation(int argc, char **argv) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *token = NULL, *reference = NULL, *report = NULL;
        _cleanup_free_ char *text = NULL, *key_text = NULL, *reference_text = NULL;
        const char *path = NULL, *key_path = NULL, *nonce = NULL, *reference_path = NULL, *phase = NULL;
        char *key, *end;
        int r;

        for (int i = 0; i < argc; i++)
                if (strncmp(argv[i], "--attestation-key=", 18) == 0 && !key_path)
                        key_path = argv[i] + 18;
                else if (strncmp(argv[i], "--nonce=", 8) == 0 && !nonce)
                        nonce = argv[i] + 8;
                else if (strncmp(argv[i], "--reference=", 12) == 0 && !reference_path)
                        reference_path = argv[i] + 12;
                else if (strncmp(argv[i], "--phase=", 8) == 0 && !phase)
                        phase = argv[i] + 8;
                else if (argv[i][0] != '-' && !path)
                        path = argv[i];
                else {
                        fprintf(stderr, "trustctl: unknown or repeated appraisal argument\n");
                        return EXIT_FAILURE;
                }
        if (!path || !*path || !key_path || !*key_path || !nonce || !*nonce ||
            !reference_path || !*reference_path || !phase || !*phase) {
                fprintf(stderr, "trustctl: appraisal requires a token file, --attestation-key=FILE, --nonce=HEX, --reference=FILE, and --phase=STRING\n");
                return EXIT_FAILURE;
        }
        r = read_attestation_file(path, ATTESTATION_TOKEN_SIZE_MAX, &text);
        if (r < 0) {
                fprintf(stderr, "trustctl: cannot read attestation: %s\n", strerror(-r));
                return EXIT_FAILURE;
        }
        r = read_attestation_file(key_path, 4096, &key_text);
        if (r < 0) {
                fprintf(stderr, "trustctl: cannot read attestation key: %s\n", strerror(-r));
                return EXIT_FAILURE;
        }
        r = read_attestation_file(reference_path, ATTESTATION_REFERENCE_SIZE_MAX, &reference_text);
        if (r < 0) {
                fprintf(stderr, "trustctl: cannot read approved reference: %s\n", strerror(-r));
                return EXIT_FAILURE;
        }
        key = key_text;
        while (isspace((unsigned char) *key))
                key++;
        end = key + strlen(key);
        while (end > key && isspace((unsigned char) end[-1]))
                *--end = 0;
        r = sd_json_parse(text, 0, &token, NULL, NULL);
        if (r >= 0)
                r = sd_json_parse(reference_text, 0, &reference, NULL, NULL);
        if (r >= 0)
                r = attestation_appraise(token, key, nonce, reference, phase, &report);
        if (r < 0) {
                fprintf(stderr, "trustctl: attestation appraisal failed: %s\n", strerror(-r));
                return EXIT_FAILURE;
        }
        r = sd_json_variant_dump(report, SD_JSON_FORMAT_PRETTY | SD_JSON_FORMAT_NEWLINE, stdout, NULL);
        if (r < 0 || fflush(stdout) != 0)
                return EXIT_FAILURE;
        return EXIT_SUCCESS;
}

static int cmd_enroll(void) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL;
        const char *cert;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.GetEnrollment", NULL, &reply) < 0)
                return EXIT_FAILURE;
        printf("ek-public: %s\n", jstr(reply, "ekPublicHex"));
        cert = jstr(reply, "ekCertHex");
        printf("ek-cert  : %s\n", *cert ? cert : "(none in NV)");
        printf("ak-public: %s\n", jstr(reply, "akPublicHex"));
        printf("ak-name  : %s\n", jstr(reply, "akNameHex"));
        return EXIT_SUCCESS;
}

static int cmd_activate_credential(const char *cred, const char *secret) {
        _cleanup_(sd_varlink_unrefp) sd_varlink *link = NULL;
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *reply = NULL, *params = NULL;

        if (!(link = connect_trustd()))
                return EXIT_FAILURE;
        if (sd_json_buildo(&params,
                        SD_JSON_BUILD_PAIR("credentialHex", SD_JSON_BUILD_STRING(cred)),
                        SD_JSON_BUILD_PAIR("secretHex", SD_JSON_BUILD_STRING(secret))) < 0)
                return EXIT_FAILURE;
        if (call(link, "io.platformd.Trust.ActivateCredential", params, &reply) < 0)
                return EXIT_FAILURE;
        printf("%s\n", jstr(reply, "challengeHex"));
        return EXIT_SUCCESS;
}

/* --- provision: record the boot reference (kernel-install path) -------------- */

static const char *state_dir(void) {
        const char *d = getenv("STATE_DIRECTORY");
        if (!d || !*d)
                d = getenv("PLATFORMD_TRUSTD_STATE");
        if (!d || !*d)
                d = "/var/lib/platformd-trustd";
        return d;
}

static bool boot_reference_id_valid(const char *id) {
        size_t n;

        if (!id || !(n = strlen(id)) || n > 128 || streq(id, ".") || streq(id, ".."))
                return false;

        for (size_t i = 0; i < n; i++)
                if (!isalnum((unsigned char) id[i]) && !strchr("._+-", id[i]))
                        return false;

        return true;
}

static int boot_reference_path(const char *id, char **ret_dir, char **ret_path) {
        char *dir = NULL, *path = NULL;

        if (!boot_reference_id_valid(id))
                return -EINVAL;
        if (asprintf(&dir, "%s/boot-references", state_dir()) < 0)
                return -ENOMEM;
        if (asprintf(&path, "%s/%s.json", dir, id) < 0) {
                free(dir);
                return -ENOMEM;
        }

        *ret_dir = dir;
        *ret_path = path;
        return 0;
}

static int run_capture(char *const argv[], char **out) {
        _cleanup_free_ char *buf = NULL;
        size_t len = 0, cap = 0;
        bool complete = false;
        int pipefd[2], status;
        pid_t pid;

        if (out)
                *out = NULL;
        if (pipe2(pipefd, O_CLOEXEC) < 0)
                return -1;
        if ((pid = fork()) < 0) {
                close(pipefd[0]);
                close(pipefd[1]);
                return -1;
        }
        if (pid == 0) {
                (void) dup2(pipefd[1], STDOUT_FILENO);
                close(pipefd[0]);
                close(pipefd[1]);
                execvp(argv[0], argv);
                _exit(127);
        }
        close(pipefd[1]);
        for (;;) {
                char chunk[4096];
                ssize_t n = read(pipefd[0], chunk, sizeof chunk);
                if (n < 0 && errno == EINTR)
                        continue;
                if (n == 0) {
                        complete = true;
                        break;
                }
                if (n < 0 || memchr(chunk, 0, (size_t) n))
                        break;
                if (out) {
                        char *nb;
                        if (len + (size_t) n + 1 > cap) {
                                cap = (len + (size_t) n + 1) * 2;
                                if (!(nb = realloc(buf, cap)))
                                        break;
                                buf = nb;
                        }
                        memcpy(buf + len, chunk, (size_t) n);
                        len += (size_t) n;
                }
        }
        close(pipefd[0]);
        while (waitpid(pid, &status, 0) < 0)
                if (errno != EINTR)
                        return -1;
        if (!complete)
                return -1;
        if (out && buf) {
                buf[len] = 0;
                *out = buf;
                buf = NULL;
        }
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Parse the '11:sha256=<hex>' lines from systemd-measure output and atomically
 * replace this boot entry's reference. Other installed entries remain valid. */
static int write_boot_reference(const char *uki, const char *reference_id, const char *measure_out) {
        _cleanup_(sd_json_variant_unrefp) sd_json_variant *arr = NULL, *ref = NULL;
        _cleanup_free_ char *formatted = NULL, *dir = NULL, *path = NULL, *tmp = NULL;
        const char *p = measure_out;
        size_t off = 0, len;
        int dirfd = -1, fd = -1, nv = 0, r;

        if (!boot_reference_id_valid(reference_id) || reference_id[0] == '.') {
                fprintf(stderr, "trustctl: invalid boot reference identifier '%s'\n", reference_id ?: "");
                return EXIT_FAILURE;
        }

        while (*p) {
                _cleanup_(sd_json_variant_unrefp) sd_json_variant *s = NULL;
                static const char prefix[] = "11:sha256=";
                char hex[65];
                const char *line, *end;

                p += strspn(p, " \t\r\n");
                line = p;
                end = line + strcspn(line, "\n");
                p = end;
                if (!*line || *line == '#')
                        continue;
                while (end > line && isspace((unsigned char) end[-1]))
                        end--;
                if ((size_t) (end - line) != strlen(prefix) + sizeof hex - 1 ||
                    strncmp(line, prefix, strlen(prefix)) != 0 ||
                    strspn(line + strlen(prefix), "0123456789abcdefABCDEF") != sizeof hex - 1) {
                        fprintf(stderr, "trustctl: invalid PCR 11 prediction in systemd-measure output\n");
                        return EXIT_FAILURE;
                }
                memcpy(hex, line + strlen(prefix), sizeof hex - 1);
                hex[sizeof hex - 1] = 0;
                if (sd_json_variant_new_string(&s, hex) < 0 || sd_json_variant_append_array(&arr, s) < 0)
                        return EXIT_FAILURE;
                nv++;
        }
        if (nv == 0) {
                fprintf(stderr, "trustctl: no PCR 11 prediction in systemd-measure output\n");
                return EXIT_FAILURE;
        }
        if (sd_json_buildo(&ref,
                        SD_JSON_BUILD_PAIR("pcrBank", SD_JSON_BUILD_STRING("sha256")),
                        SD_JSON_BUILD_PAIR("pcr11", SD_JSON_BUILD_VARIANT(arr)),
                        SD_JSON_BUILD_PAIR("uki", SD_JSON_BUILD_STRING(uki)),
                        SD_JSON_BUILD_PAIR("referenceId", SD_JSON_BUILD_STRING(reference_id))) < 0 ||
            sd_json_variant_format(ref, SD_JSON_FORMAT_NEWLINE, &formatted) < 0)
                return EXIT_FAILURE;

        if ((mkdir(state_dir(), 0700) < 0 && errno != EEXIST) ||
            boot_reference_path(reference_id, &dir, &path) < 0 ||
            (mkdir(dir, 0700) < 0 && errno != EEXIST) ||
            asprintf(&tmp, "%s/.%s.tmp.%ld", dir, reference_id, (long) getpid()) < 0)
                return EXIT_FAILURE;

        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) {
                fprintf(stderr, "trustctl: cannot create %s: %s\n", tmp, strerror(errno));
                return EXIT_FAILURE;
        }
        len = strlen(formatted);
        while (off < len) {
                ssize_t n = write(fd, formatted + off, len - off);
                if (n < 0) {
                        r = -errno;
                        goto fail;
                }
                if (n == 0) {
                        r = -EIO;
                        goto fail;
                }
                off += (size_t) n;
        }
        if (fsync(fd) < 0) {
                r = -errno;
                goto fail;
        }
        if (close(fd) < 0) {
                fd = -1;
                r = -errno;
                goto fail;
        }
        fd = -1;
        if (rename(tmp, path) < 0) {
                r = -errno;
                goto fail;
        }
        if ((dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0 ||
            fsync(dirfd) < 0) {
                r = -errno;
                goto fail;
        }
        close(dirfd);
        printf("provisioned boot reference: %d PCR 11 value(s) for %s (%s)\n",
               nv, uki, reference_id);
        return EXIT_SUCCESS;

fail:
        if (fd >= 0)
                close(fd);
        if (dirfd >= 0)
                close(dirfd);
        (void) unlink(tmp);
        fprintf(stderr, "trustctl: cannot install %s: %s\n", path, strerror(-r));
        return EXIT_FAILURE;
}

static int remove_boot_reference(const char *reference_id) {
        _cleanup_free_ char *dir = NULL, *path = NULL;
        int fd;

        if (boot_reference_path(reference_id, &dir, &path) < 0) {
                fprintf(stderr, "trustctl: invalid boot reference identifier '%s'\n", reference_id ?: "");
                return EXIT_FAILURE;
        }
        if (unlink(path) < 0 && errno != ENOENT) {
                fprintf(stderr, "trustctl: cannot remove %s: %s\n", path, strerror(errno));
                return EXIT_FAILURE;
        }
        if ((fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) >= 0) {
                (void) fsync(fd);
                close(fd);
        }
        return EXIT_SUCCESS;
}

static int cmd_provision(const char *uki, const char *reference_id) {
        static const char *const secs[] = {
                "linux", "osrel", "cmdline", "initrd", "ucode", "splash", "dtb", "uname", "sbat",
                "pcrpkey", "dtbauto", "hwids", "profile", "efifw",
        };
        size_t nsec = sizeof secs / sizeof *secs;
        char tmpl[] = "/tmp/trustctl-provision.XXXXXX";
        char section_file[sizeof secs / sizeof *secs][PATH_MAX] = {};
        char *measure_arg[sizeof secs / sizeof *secs] = {};
        _cleanup_free_ char *out = NULL;
        char *margv[3 + sizeof secs / sizeof *secs + 1];
        int mc = 0, rc = EXIT_FAILURE, fd, r;
        struct stat st;
        uint8_t *img;
        char *tmp;

        fd = open(uki, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        if (fd < 0 || fstat(fd, &st) < 0) {
                fprintf(stderr, "trustctl: cannot read UKI %s: %s\n", uki, strerror(errno));
                if (fd >= 0)
                        close(fd);
                return EXIT_FAILURE;
        }
        if (!S_ISREG(st.st_mode) || st.st_size <= 0 || (uintmax_t) st.st_size > SIZE_MAX) {
                fprintf(stderr, "trustctl: expected a non-empty regular UKI file: %s\n", uki);
                close(fd);
                return EXIT_FAILURE;
        }
        img = mmap(NULL, (size_t) st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (img == MAP_FAILED) {
                fprintf(stderr, "trustctl: mmap %s: %s\n", uki, strerror(errno));
                return EXIT_FAILURE;
        }
        if (!(tmp = mkdtemp(tmpl))) {
                fprintf(stderr, "trustctl: mkdtemp: %s\n", strerror(errno));
                munmap(img, (size_t) st.st_size);
                return EXIT_FAILURE;
        }

        /* Extract each UKI PE section, then drive systemd-measure over the ones
         * present. This is the computation systemd-stub uses for PCR 11. */
        margv[mc++] = (char *) SYSTEMD_MEASURE;
        margv[mc++] = (char *) "calculate";
        margv[mc++] = (char *) "--bank=sha256";
        for (size_t i = 0; i < nsec; i++) {
                char sect[16];
                int n;

                n = snprintf(section_file[i], sizeof section_file[i], "%s/%s", tmp, secs[i]);
                if (n < 0 || (size_t) n >= sizeof section_file[i]) {
                        fprintf(stderr, "trustctl: temporary section path is too long\n");
                        goto finish;
                }
                snprintf(sect, sizeof sect, ".%s", secs[i]);
                long extracted = pe_extract_section(img, (size_t) st.st_size, sect, section_file[i]);
                if (extracted < 0 || (i == 0 && extracted == 0)) {
                        fprintf(stderr, "trustctl: invalid, missing, or unsupported UKI section %s\n", sect);
                        goto finish;
                }
                if (extracted > 0) {
                        if (asprintf(&measure_arg[i], "--%s=%s", secs[i], section_file[i]) < 0) {
                                measure_arg[i] = NULL;
                                goto finish;
                        }
                        margv[mc++] = measure_arg[i];
                }
        }
        margv[mc] = NULL;
        munmap(img, (size_t) st.st_size);
        img = NULL;

        r = run_capture(margv, &out);
        if (r == 127)
                fprintf(stderr, "trustctl: cannot execute %s\n", SYSTEMD_MEASURE);
        else if (r != 0 || !out)
                fprintf(stderr, "trustctl: systemd-measure could not calculate PCR 11 for %s\n", uki);
        else
                rc = write_boot_reference(uki, reference_id, out);

finish:
        if (img)
                munmap(img, (size_t) st.st_size);
        for (size_t i = 0; i < nsec; i++)
                if (section_file[i][0])
                        unlink(section_file[i]);
        for (size_t i = 0; i < nsec; i++)
                free(measure_arg[i]);
        (void) rmdir(tmp);
        return rc;
}

static void usage(void) {
        printf("trustctl - inspect platform-authentication state\n\n"
               "  trustctl status                   Boot evidence and this session\n"
               "  trustctl pcrs                     TPM PCR bank (measured boot)\n"
               "  trustctl attest [nonceHex]        Produce a TPM quote (attestation)\n"
               "  trustctl attest-token [nonceHex]  Platformd attestation evidence envelope\n"
               "  trustctl verify-attestation FILE --attestation-key=FILE --nonce=HEX\n"
               "                                  Verify evidence against an expected key and challenge\n"
               "  trustctl appraise-attestation FILE --attestation-key=FILE --nonce=HEX --reference=FILE --phase=STRING\n"
               "                                  Compare verified PCR 11 against an approved reference\n"
               "  trustctl enroll                   EK/AK enrollment evidence (credential activation)\n"
               "  trustctl verify-endorsement FILE --trust-anchor=PEM [--certificate-chain=PEM] --revocations=JSON\n"
               "  trustctl enrollment-begin FILE --state-dir=DIR --endorsement-key=FILE --lifetime=SECONDS\n"
               "  trustctl enrollment-begin FILE --state-dir=DIR --trust-anchor=PEM [--certificate-chain=PEM] --revocations=JSON --lifetime=SECONDS\n"
               "  trustctl enrollment-complete KEY --state-dir=DIR --request-id=HEX --response=FILE\n"
               "  trustctl enrollment-status KEY --state-dir=DIR\n"
               "  trustctl enrollment-revoke KEY --state-dir=DIR\n"
               "  trustctl request-begin KEY --state-dir=DIR --request=FILE --lifetime=SECONDS\n"
               "  trustctl request-cancel KEY --state-dir=DIR --request-id=HEX\n"
               "  trustctl request-complete KEY --state-dir=DIR --request-id=HEX --token=FILE --reference=FILE --phase=STRING --allow-root-declared-authentication\n"
               "  trustctl activate-credential <cred> <secret>  Answer a MakeCredential challenge\n"
               "  trustctl list-sessions            Visible logind sessions\n"
               "  trustctl session <id>             One session's trust record\n"
               "  trustctl explain <policy> [id]    Evaluate a named policy (id for session policies)\n"
               "  trustctl events                   Recent authentication events\n"
               "  trustctl runtime-log              Runtime auth measurement log (UID 0 only)\n"
               "  trustctl provision <uki> [id]     Record one boot-entry reference\n"
               "  trustctl remove-boot-reference <id>  Remove one boot-entry reference\n");
}

static int dispatch_command(int argc, char *argv[]) {
        const char *cmd = argc > 1 ? argv[1] : "status";

        if (streq(cmd, "status") && argc <= 2)
                return cmd_status();
        if (streq(cmd, "list-sessions") && argc == 2)
                return cmd_list_sessions();
        if (streq(cmd, "session") && argc == 3)
                return cmd_session(argv[2]);
        if (streq(cmd, "explain") && (argc == 3 || argc == 4))
                return cmd_explain(argv[2], argc > 3 ? argv[3] : "");
        if (streq(cmd, "events") && argc == 2)
                return cmd_events();
        if (streq(cmd, "runtime-log") && argc == 2)
                return cmd_runtime_log();
        if (streq(cmd, "provision") && (argc == 3 || argc == 4))
                return cmd_provision(argv[2], argc > 3 ? argv[3] :
                                     strrchr(argv[2], '/') ? strrchr(argv[2], '/') + 1 : argv[2]);
        if (streq(cmd, "remove-boot-reference") && argc == 3)
                return remove_boot_reference(argv[2]);
        if (streq(cmd, "pcrs") && argc == 2)
                return cmd_pcrs();
        if (streq(cmd, "attest") && argc <= 3)
                return cmd_attest(argc > 2 ? argv[2] : NULL);
        if (streq(cmd, "attest-token") && argc <= 3)
                return cmd_attest_token(argc > 2 ? argv[2] : NULL);
        if (streq(cmd, "verify-attestation"))
                return cmd_verify_attestation(argc - 2, argv + 2);
        if (streq(cmd, "appraise-attestation"))
                return cmd_appraise_attestation(argc - 2, argv + 2);
        if (streq(cmd, "verify-endorsement") || streq(cmd, "enrollment-begin") || streq(cmd, "enrollment-complete") ||
            streq(cmd, "enrollment-status") || streq(cmd, "enrollment-revoke") ||
            streq(cmd, "request-begin") || streq(cmd, "request-cancel") || streq(cmd, "request-complete"))
                return cmd_enrollment(cmd, argc - 2, argv + 2);
        if (streq(cmd, "enroll") && argc == 2)
                return cmd_enroll();
        if (streq(cmd, "activate-credential") && argc == 4)
                return cmd_activate_credential(argv[2], argv[3]);
        if (argc == 2 && (streq(cmd, "help") || streq(cmd, "-h") || streq(cmd, "--help"))) {
                usage();
                return EXIT_SUCCESS;
        }
        fprintf(stderr, "trustctl: unknown command or wrong number of arguments for '%s'\n\n", cmd);
        usage();
        return EXIT_FAILURE;
}

int main(int argc, char *argv[]) {
        int r;

        r = dispatch_command(argc, argv);
        if (r == EXIT_SUCCESS && (fflush(stdout) != 0 || ferror(stdout))) {
                fprintf(stderr, "trustctl: failed to write output\n");
                return EXIT_FAILURE;
        }

        return r;
}
