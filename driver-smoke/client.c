// Public libmongoc 1.x APIs only. Use a unique test key in a local test vault.
#include <mongoc/mongoc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(call)                                                                                               \
    do {                                                                                                          \
        if (!(call)) {                                                                                            \
            if (aws) fprintf(stderr, "AWS smoke failed at line %d (domain %u, code %u)\n", __LINE__, err.domain, err.code); \
            else fprintf(stderr, "%s: %s\n", #call, err.message);                                                 \
            exit(1);                                                                                              \
        }                                                                                                         \
    } while (0)

int main(int argc, char **argv) {
    const bool aws = argc == 4 && strcmp(argv[1], "--aws") == 0;
    const bool kmip = argc == 7 && strcmp(argv[1], "--kmip") == 0;
    if (!aws && !kmip && argc != 1) return 2;
    mongoc_init();
    bson_error_t err = {0};
    mongoc_client_t *client = mongoc_client_new((aws || kmip) ? argv[2] : "mongodb://localhost:27017/?directConnection=true");
    CHECK(client);
    uint8_t local[96] = {0};
    bson_t *providers = BCON_NEW("local", "{", "key", BCON_BIN(BSON_SUBTYPE_BINARY, local, sizeof local), "}");
    if (aws) {
        const char *access = getenv("MONGOC_TEST_AWS_ACCESS_KEY_ID");
        const char *secret = getenv("MONGOC_TEST_AWS_SECRET_ACCESS_KEY");
        const char *token = getenv("MONGOC_TEST_AWS_SESSION_TOKEN");
        if (!access || !secret) {
            access = getenv("FLE_AWS_KEY");
            secret = getenv("FLE_AWS_SECRET");
        }
        CHECK(access && secret);
        bson_t config;
        CHECK(BSON_APPEND_DOCUMENT_BEGIN(providers, "aws", &config));
        CHECK(BSON_APPEND_UTF8(&config, "accessKeyId", access));
        CHECK(BSON_APPEND_UTF8(&config, "secretAccessKey", secret));
        if (token && *token) CHECK(BSON_APPEND_UTF8(&config, "sessionToken", token));
        CHECK(bson_append_document_end(providers, &config));
    }
    mongoc_client_encryption_opts_t *cfg = mongoc_client_encryption_opts_new();
    if (kmip) {
        BCON_APPEND(providers, "kmip", "{", "endpoint", BCON_UTF8(argv[3]), "}");
        bson_t *tls = BCON_NEW("kmip", "{", "tlsCAFile", BCON_UTF8(argv[4]),
                               "tlsCertificateKeyFile", BCON_UTF8(argv[5]), "}");
        mongoc_client_encryption_opts_set_tls_opts(cfg, tls);
        bson_destroy(tls);
    }
    mongoc_client_encryption_opts_set_keyvault_client(cfg, client);
    mongoc_client_encryption_opts_set_keyvault_namespace(cfg, "driver_smoke", "key_vault");
    mongoc_client_encryption_opts_set_kms_providers(cfg, providers);
    mongoc_client_encryption_t *enc = mongoc_client_encryption_new(cfg, &err);
    CHECK(enc);
    bson_oid_t oid;
    bson_oid_init(&oid, NULL);
    char name[25];
    bson_oid_to_string(&oid, name);
    char *names[] = {name};
    mongoc_client_encryption_datakey_opts_t *dk = mongoc_client_encryption_datakey_opts_new();
    mongoc_client_encryption_datakey_opts_set_keyaltnames(dk, names, 1);
    bson_value_t id, encrypted, decrypted;
    if (aws) {
        bson_t *master = BCON_NEW("region", "us-east-1", "key", BCON_UTF8(argv[3]));
        mongoc_client_encryption_datakey_opts_set_masterkey(dk, master);
        bson_destroy(master);
    }
    if (kmip) {
        bson_t *master = BCON_NEW("delegated", BCON_BOOL(strcmp(argv[6], "true") == 0));
        mongoc_client_encryption_datakey_opts_set_masterkey(dk, master);
        bson_destroy(master);
    }
    const char *provider = kmip ? "kmip" : (aws ? "aws" : "local");
    CHECK(mongoc_client_encryption_create_datakey(enc, provider, dk, &id, &err));
    bson_value_t plain = {.value_type = BSON_TYPE_INT32, .value.v_int32 = -42};
    mongoc_client_encryption_encrypt_opts_t *opts = mongoc_client_encryption_encrypt_opts_new();
    mongoc_client_encryption_encrypt_opts_set_keyaltname(opts, name);
    mongoc_client_encryption_encrypt_opts_set_algorithm(opts, MONGOC_AEAD_AES_256_CBC_HMAC_SHA_512_RANDOM);
    CHECK(mongoc_client_encryption_encrypt(enc, &plain, opts, &encrypted, &err));
    bson_t filter = BSON_INITIALIZER;
    CHECK(bson_append_value(&filter, "_id", -1, &id));
    CHECK(mongoc_client_encryption_rewrap_many_datakey(enc, &filter, "local", NULL, NULL, &err));
    // A fresh client must read the rewrapped key from MongoDB.
    mongoc_client_encryption_destroy(enc);
    enc = mongoc_client_encryption_new(cfg, &err);
    CHECK(enc);
    CHECK(mongoc_client_encryption_decrypt(enc, &encrypted, &decrypted, &err));
    CHECK(decrypted.value_type == BSON_TYPE_INT32 && decrypted.value.v_int32 == -42);
    CHECK(mongoc_client_encryption_delete_key(enc, &id, NULL, &err));
    CHECK(mongoc_client_encryption_rewrap_many_datakey(enc, &filter, NULL, NULL, NULL, &err));
    bson_destroy(&filter);
    bson_value_destroy(&id);
    bson_value_destroy(&encrypted);
    bson_value_destroy(&decrypted);
    mongoc_client_encryption_encrypt_opts_destroy(opts);
    mongoc_client_encryption_datakey_opts_destroy(dk);
    mongoc_client_encryption_destroy(enc);
    mongoc_client_encryption_opts_destroy(cfg);
    bson_destroy(providers);
    mongoc_client_destroy(client);
    mongoc_cleanup();
    puts("PASS C driver: create, alias, random encrypt, rewrap, cold decrypt, empty rewrap");
}
