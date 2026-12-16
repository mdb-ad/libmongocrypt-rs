#include <mongocrypt.h>
#include <stddef.h>
#include <stdio.h>

int main(void) {
    printf("{\"size\":%zu,\"align\":%zu,\"data\":%zu,\"len\":%zu,"
           "\"state_size\":%zu,\"status_size\":%zu,\"log_size\":%zu}\n",
           sizeof(mongocrypt_binary_t), _Alignof(mongocrypt_binary_t), offsetof(mongocrypt_binary_t, data),
           offsetof(mongocrypt_binary_t, len), sizeof(mongocrypt_ctx_state_t), sizeof(mongocrypt_status_type_t),
           sizeof(mongocrypt_log_level_t));
    return 0;
}
