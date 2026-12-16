// Public libmongoc 1.x APIs only. Use a unique test key in a local test vault.
#include <mongoc/mongoc.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(call)                                                                                               \
    do {                                                                                                          \
        if (!(call)) {                                                                                            \
            fprintf(stderr, "%s: %s\n", #call, err.message);                                                      \
            exit(1);                                                                                              \
        }                                                                                                         \
    } while (0)

int main(void) {
    mongoc_init();
    bson_error_t err = {0};
    mongoc_client_t *client = mongoc_client_new("mongodb://localhost:27017/?directConnection=true");
    CHECK(client);
    uint8_t local[96] = {0};
    bson_t *providers = BCON_NEW("local", "{", "key", BCON_BIN(BSON_SUBTYPE_BINARY, local, sizeof local), "}");
    mongoc_client_encryption_opts_t *cfg = mongoc_client_encryption_opts_new();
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
    CHECK(mongoc_client_encryption_create_datakey(enc, "local", dk, &id, &err));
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
