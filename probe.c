// Fixed synthetic fixtures only. Emit one tab-separated event per public call.
#define _GNU_SOURCE
#include <bson/bson.h>
#include <dlfcn.h>
#include <mongocrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void check(bool ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "probe failed: %s\n", what);
        exit(1);
    }
}

#define REQUIRE(expr) check((expr), #expr)
#define CREATE(var, fn, ...)                                                                                      \
    do {                                                                                                          \
        (var) = fn(__VA_ARGS__);                                                                                  \
        REQUIRE((var) != NULL);                                                                                   \
        puts(#fn "\tok");                                                                                         \
    } while (0)
#define DROP(fn, obj)                                                                                             \
    do {                                                                                                          \
        fn(obj);                                                                                                  \
        puts(#fn);                                                                                                \
    } while (0)
#define EXPECT(value, fn, ...)                                                                                    \
    do {                                                                                                          \
        bool ok = fn(__VA_ARGS__);                                                                                \
        printf(#fn "\t%d\n", ok);                                                                                 \
        check(ok == (value), #fn);                                                                                \
    } while (0)

static void bytes(const char *name, const void *data, size_t len) {
    const uint8_t *p = data;
    printf("%s\t", name);
    for (size_t i = 0; i < len; ++i)
        printf("%02x", p[i]);
    putchar('\n');
}

static void state(mongocrypt_ctx_t *ctx, mongocrypt_ctx_state_t expected) {
    mongocrypt_ctx_state_t actual = mongocrypt_ctx_state(ctx);
    printf("mongocrypt_ctx_state\t%d\n", (int)actual);
    REQUIRE(actual == expected);
}

static mongocrypt_t *client(void) {
    uint8_t local[96] = {0};
    mongocrypt_binary_t key = {local, sizeof local};
    mongocrypt_t *crypt;
    CREATE(crypt, mongocrypt_new);
    EXPECT(true, mongocrypt_setopt_kms_provider_local, crypt, &key);
    memset(local, 0xff, sizeof local);
    EXPECT(true, mongocrypt_init, crypt);
    return crypt;
}

static void missing_key(mongocrypt_ctx_t *ctx) {
    EXPECT(false, mongocrypt_ctx_mongo_done, ctx);
    state(ctx, MONGOCRYPT_CTX_ERROR);
    mongocrypt_status_t *status;
    CREATE(status, mongocrypt_status_new);
    EXPECT(false, mongocrypt_ctx_status, ctx, status);
    EXPECT(false, mongocrypt_status_ok, status);
    printf("mongocrypt_status_type\t%d\n", (int)mongocrypt_status_type(status));
    printf("mongocrypt_status_code\t%u\n", mongocrypt_status_code(status));
    uint32_t len = 0;
    const char *msg = mongocrypt_status_message(status, &len);
    REQUIRE(msg && len == strlen(msg));
    bytes("mongocrypt_status_message", msg, len);
    DROP(mongocrypt_status_destroy, status);
}

enum scenario { COLD, WARM, DECRYPT, MISSING };

static bson_t *run(mongocrypt_t *crypt, enum scenario mode, const bson_t *input, const char *fixture) {
    const char *names[] = {"cold", "warm", "decrypt", "missing"};
    printf("case\t%s\n", names[mode]);
    mongocrypt_ctx_t *ctx;
    CREATE(ctx, mongocrypt_ctx_new, crypt);
    bson_t *copy = bson_copy(input);
    mongocrypt_binary_t *in;
    CREATE(in, mongocrypt_binary_new_from_data, (uint8_t *)bson_get_data(copy), copy->len);
    if (mode == DECRYPT) {
        EXPECT(true, mongocrypt_ctx_explicit_decrypt_init, ctx, in);
    } else {
        uint8_t id[16];
        memset(id, 'a', sizeof id);
        mongocrypt_binary_t uuid = {id, sizeof id};
        EXPECT(true, mongocrypt_ctx_setopt_key_id, ctx, &uuid);
        EXPECT(true, mongocrypt_ctx_setopt_algorithm, ctx, MONGOCRYPT_ALGORITHM_DETERMINISTIC_STR, -1);
        EXPECT(true, mongocrypt_ctx_explicit_encrypt_init, ctx, in);
    }
    DROP(mongocrypt_binary_destroy, in);
    bson_destroy(copy);

    mongocrypt_binary_t filter = {0};
    if (mode != WARM) {
        state(ctx, MONGOCRYPT_CTX_NEED_MONGO_KEYS);
        EXPECT(true, mongocrypt_ctx_mongo_op, ctx, &filter);
        // Capture at return: the reference decrypt path can change this view later.
        bytes("filter", filter.data, filter.len);
        if (mode == MISSING) {
            missing_key(ctx);
            DROP(mongocrypt_ctx_destroy, ctx);
            return NULL;
        }
        bson_error_t err;
        bson_json_reader_t *reader = bson_json_reader_new_from_file(fixture, &err);
        REQUIRE(reader != NULL);
        bson_t doc = BSON_INITIALIZER;
        REQUIRE(bson_json_reader_read(reader, &doc, &err) == 1);
        bson_json_reader_destroy(reader);
        mongocrypt_binary_t key = {(void *)bson_get_data(&doc), doc.len};
        EXPECT(true, mongocrypt_ctx_mongo_feed, ctx, &key);
        bson_destroy(&doc);
        EXPECT(true, mongocrypt_ctx_mongo_done, ctx);
    }
    state(ctx, MONGOCRYPT_CTX_READY);
    mongocrypt_binary_t *out;
    CREATE(out, mongocrypt_binary_new);
    EXPECT(true, mongocrypt_ctx_finalize, ctx, out);
    state(ctx, MONGOCRYPT_CTX_DONE);
    uint32_t len = mongocrypt_binary_len(out);
    printf("mongocrypt_binary_len\t%u\n", len);
    uint8_t *data = mongocrypt_binary_data(out);
    REQUIRE(data && data == out->data && len == out->len);
    puts("mongocrypt_binary_data\tok");
    DROP(mongocrypt_binary_destroy, out);
    bytes("result", data, len);
    bson_t *result = bson_new_from_data(data, len);
    REQUIRE(result != NULL);
    DROP(mongocrypt_ctx_destroy, ctx);
    return result;
}

int main(int argc, char **argv) {
    REQUIRE(argc == 3);
    Dl_info info;
    struct stat loaded, expected;
    REQUIRE(dladdr((void *)mongocrypt_version, &info));
    REQUIRE(stat(info.dli_fname, &loaded) == 0 && stat(argv[1], &expected) == 0);
    if (loaded.st_dev != expected.st_dev || loaded.st_ino != expected.st_ino) {
        fprintf(stderr, "wrong image: loaded %s, expected %s\n", info.dli_fname, argv[1]);
        return 2;
    }
    printf("mongocrypt_version\t%s\n", mongocrypt_version(NULL));
    bson_t plain = BSON_INITIALIZER;
    REQUIRE(BSON_APPEND_UTF8(&plain, "v", "hello"));
    mongocrypt_t *crypt = client();
    bson_t *cold = run(crypt, COLD, &plain, argv[2]);
    bson_t *warm = run(crypt, WARM, &plain, argv[2]);
    REQUIRE(bson_equal(cold, warm));
    DROP(mongocrypt_destroy, crypt);
    crypt = client();
    bson_t *decoded = run(crypt, DECRYPT, cold, argv[2]);
    REQUIRE(bson_equal(decoded, &plain));
    DROP(mongocrypt_destroy, crypt);
    crypt = client();
    run(crypt, MISSING, &plain, argv[2]);
    DROP(mongocrypt_destroy, crypt);
    bson_destroy(decoded);
    bson_destroy(warm);
    bson_destroy(cold);
    bson_destroy(&plain);
    return 0;
}
