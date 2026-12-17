/*
 * Exhaustive differential-test harness: runs the upstream libmongocrypt
 * `unicode_fold` C implementation over every Unicode codepoint (and a set of
 * multi-character strings) under the three valid fold-option combinations,
 * writing the results as a table for comparison against the Rust port
 * (src/text_fold.rs, test `exhaustive_against_c_reference`).
 *
 * Line format, all fields hex-encoded UTF-8:
 *   <input_hex>\t<case_fold_hex>\t<diacritic_fold_hex>\t<both_hex>
 *
 * Not part of the crate build; run via local_text.py.
 *
 * Copyright 2019-present MongoDB, Inc.
 * Licensed under the Apache License, Version 2.0.
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unicode/fold.h"

static void print_hex(const char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", (unsigned char)buf[i]);
    }
}

static void emit(const char *in, size_t in_len) {
    char *outs[3];
    size_t lens[3];
    const unicode_fold_options_t opts[3] = {kUnicodeFoldToLower,
                                            kUnicodeFoldRemoveDiacritics,
                                            kUnicodeFoldToLower | kUnicodeFoldRemoveDiacritics};
    for (int i = 0; i < 3; i++) {
        mongocrypt_status_t *status = mongocrypt_status_new();
        if (!unicode_fold(in, in_len, opts[i], &outs[i], &lens[i], status)) {
            fprintf(stderr, "unicode_fold failed for input: %s\n",
                    mongocrypt_status_message(status, NULL));
            mongocrypt_status_destroy(status);
            exit(1);
        }
        mongocrypt_status_destroy(status);
    }
    print_hex(in, in_len);
    putchar('\t');
    for (int i = 0; i < 3; i++) {
        print_hex(outs[i], lens[i]);
        putchar(i == 2 ? '\n' : '\t');
        bson_free(outs[i]);
    }
}

static size_t utf8_encode(uint32_t cp, char out[4]) {
    if (cp <= 0x7f) {
        out[0] = (char)cp;
        return 1;
    } else if (cp <= 0x7ff) {
        out[0] = (char)((cp >> 6) | 0xc0);
        out[1] = (char)((cp & 0x3f) | 0x80);
        return 2;
    } else if (cp <= 0xffff) {
        out[0] = (char)((cp >> 12) | 0xe0);
        out[1] = (char)(((cp >> 6) & 0x3f) | 0x80);
        out[2] = (char)((cp & 0x3f) | 0x80);
        return 3;
    } else {
        out[0] = (char)((cp >> 18) | 0xf0);
        out[1] = (char)(((cp >> 12) & 0x3f) | 0x80);
        out[2] = (char)(((cp >> 6) & 0x3f) | 0x80);
        out[3] = (char)((cp & 0x3f) | 0x80);
        return 4;
    }
}

int main(void) {
    char buf[4];
    // Every Unicode scalar value (surrogates U+D800..U+DFFF are skipped:
    // they are not valid in UTF-8 strings).
    for (uint32_t cp = 0; cp <= 0x10FFFF; cp++) {
        if (cp >= 0xD800 && cp <= 0xDFFF) {
            continue;
        }
        size_t len = utf8_encode(cp, buf);
        emit(buf, len);
    }
    // A few multi-character strings exercising combined interactions.
    emit("Hello, World!", 13);
    emit("\xc3\x80\xc3\xa0\xc2\xa8\x5e\x60", 8); // À à ¨ ^ `
    emit("\xe1\xba\x9e\xef\xac\x81", 6);         // ẞ ﬁ
    emit("\xf0\x9f\x98\x80\xe4\xb8\xad", 7);     // 😀 中
    return 0;
}
