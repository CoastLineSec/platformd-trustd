/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <assert.h>
#include <errno.h>
#include <stdbool.h>

#include <systemd/sd-json.h>

static inline bool duplicate_key_accepted(int r) {
        assert(r >= 0 || r == -ENOTUNIQ);
        return r >= 0;
}

static inline bool parse_duplicate_key(const char *text, sd_json_variant **ret) {
        return duplicate_key_accepted(sd_json_parse(text, 0, ret, NULL, NULL));
}
