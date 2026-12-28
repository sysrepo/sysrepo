/**
 * @file application_encrypt_example.c
 * @author Phat Le
 * @brief example of an application encrypting a leaf value before it is stored
 *
 * @copyright
 * Copyright (c) 2026 Phat Le
 *
 * This source code is licensed under BSD 3-Clause License (the "License").
 * You may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://opensource.org/licenses/BSD-3-Clause
 */

#define _QNX_SOURCE /* sleep() */
#define _GNU_SOURCE

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "sysrepo.h"

#define SECRET_XPATH "/examples:cont/l"
#define ENC_PREFIX "$aes-256-gcm$"
#define KEY_LEN 32
#define IV_LEN 12
#define TAG_LEN 16

volatile int exit_application = 0;

/**
 * @brief Encrypt a string with AES-256-GCM.
 *
 * @param[in] key Key of KEY_LEN bytes.
 * @param[in] plain String to encrypt.
 * @return ENC_PREFIX followed by base64 of IV, tag, and ciphertext, NULL on error.
 */
static char *
encrypt_value(const unsigned char *key, const char *plain)
{
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char *raw = NULL;
    char *result = NULL;
    int plain_len = strlen(plain), len, raw_len = IV_LEN + TAG_LEN + plain_len, ok = 0;

    raw = malloc(raw_len + 1);
    result = malloc(strlen(ENC_PREFIX) + 4 * ((raw_len + 2) / 3) + 1);
    ctx = EVP_CIPHER_CTX_new();
    if (!raw || !result || !ctx) {
        goto cleanup;
    }

    /* never use the same IV twice with one key */
    if (RAND_bytes(raw, IV_LEN) != 1) {
        goto cleanup;
    }

    if ((EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, raw) != 1) ||
            (EVP_EncryptUpdate(ctx, raw + IV_LEN + TAG_LEN, &len, (const unsigned char *)plain, plain_len) != 1) ||
            (EVP_EncryptFinal_ex(ctx, raw + IV_LEN + TAG_LEN + len, &len) != 1) ||
            (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, raw + IV_LEN) != 1)) {
        goto cleanup;
    }

    strcpy(result, ENC_PREFIX);
    EVP_EncodeBlock((unsigned char *)result + strlen(ENC_PREFIX), raw, raw_len);
    ok = 1;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    free(raw);
    if (!ok) {
        free(result);
        result = NULL;
    }
    return result;
}

/**
 * @brief Decrypt a value created by encrypt_value().
 *
 * @param[in] key Key of KEY_LEN bytes.
 * @param[in] value Value to decrypt.
 * @return Decrypted string, NULL if the value is not encrypted with this key.
 */
static char *
decrypt_value(const unsigned char *key, const char *value)
{
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char *raw = NULL;
    char *plain = NULL;
    int b64_len, raw_len, plain_len, len, ok = 0;

    if (strncmp(value, ENC_PREFIX, strlen(ENC_PREFIX))) {
        return NULL;
    }
    value += strlen(ENC_PREFIX);
    b64_len = strlen(value);

    raw = malloc(3 * (b64_len / 4) + 3);
    ctx = EVP_CIPHER_CTX_new();
    if (!raw || !ctx) {
        goto cleanup;
    }

    /* the decoded length includes the padding */
    raw_len = EVP_DecodeBlock(raw, (const unsigned char *)value, b64_len);
    if ((b64_len > 1) && (value[b64_len - 1] == '=')) {
        raw_len -= (value[b64_len - 2] == '=') ? 2 : 1;
    }
    plain_len = raw_len - IV_LEN - TAG_LEN;
    if (plain_len < 0) {
        goto cleanup;
    }

    plain = malloc(plain_len + 1);
    if (!plain) {
        goto cleanup;
    }

    if ((EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, raw) != 1) ||
            (EVP_DecryptUpdate(ctx, (unsigned char *)plain, &len, raw + IV_LEN + TAG_LEN, plain_len) != 1) ||
            (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, raw + IV_LEN) != 1) ||
            (EVP_DecryptFinal_ex(ctx, (unsigned char *)plain + len, &len) != 1)) {
        OPENSSL_cleanse(plain, plain_len);
        goto cleanup;
    }

    plain[plain_len] = '\0';
    ok = 1;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    free(raw);
    if (!ok) {
        free(plain);
        plain = NULL;
    }
    return plain;
}

/**
 * @brief Read the stored value and decrypt it.
 *
 * @param[in] session Session to use.
 * @param[in] key Key of KEY_LEN bytes.
 * @param[in] encrypt Whether to encrypt a stored clear text, not allowed in a callback.
 * @return Error code.
 */
static int
use_secret(sr_session_ctx_t *session, const unsigned char *key, int encrypt)
{
    sr_val_t *val = NULL;
    char *plain;
    int rc;

    rc = sr_get_item(session, SECRET_XPATH, 0, &val);
    if (rc == SR_ERR_NOT_FOUND) {
        printf("No secret is stored.\n");
        return SR_ERR_OK;
    } else if (rc != SR_ERR_OK) {
        return rc;
    }

    printf("Stored value: %s\n", val->data.string_val);

    plain = decrypt_value(key, val->data.string_val);
    if (plain) {
        /* printed only to show that it works, a real application must never do this */
        printf("Decrypted value: %s\n", plain);
        OPENSSL_cleanse(plain, strlen(plain));
        free(plain);
    } else if (!strncmp(val->data.string_val, ENC_PREFIX, strlen(ENC_PREFIX))) {
        printf("The stored value was encrypted with another key!\n");
    } else if (encrypt) {
        /* setting the same clear text again would be no change and generate no event, store the encrypted value */
        printf("The value was stored while no one was subscribed, encrypting it.\n");
        plain = encrypt_value(key, val->data.string_val);
        rc = plain ? sr_set_item_str(session, SECRET_XPATH, plain, NULL, 0) : SR_ERR_INTERNAL;
        if (rc == SR_ERR_OK) {
            rc = sr_apply_changes(session, 0);
        }
        free(plain);
    }

    sr_free_val(val);
    return rc;
}

static int
encrypt_changes(sr_session_ctx_t *session, const unsigned char *key)
{
    sr_change_iter_t *it = NULL;
    sr_change_oper_t oper;
    sr_val_t *old_value, *new_value;
    char *str;
    int rc;

    rc = sr_get_changes_iter(session, SECRET_XPATH, &it);
    if (rc != SR_ERR_OK) {
        return rc;
    }

    while ((rc = sr_get_change_next(session, it, &oper, &old_value, &new_value)) == SR_ERR_OK) {
        if ((oper == SR_OP_CREATED) || (oper == SR_OP_MODIFIED)) {
            str = decrypt_value(key, new_value->data.string_val);
            if (str) {
                /* already encrypted, for example a restored backup */
                OPENSSL_cleanse(str, strlen(str));
            } else if (!strncmp(new_value->data.string_val, ENC_PREFIX, strlen(ENC_PREFIX))) {
                sr_session_set_error_message(session, "Value of \"%s\" was encrypted with another key.",
                        new_value->xpath);
                rc = SR_ERR_INVAL_ARG;
            } else {
                str = encrypt_value(key, new_value->data.string_val);

                /* the changed value replaces the original one, do not call sr_apply_changes() */
                rc = str ? sr_set_item_str(session, new_value->xpath, str, NULL, 0) : SR_ERR_INTERNAL;
            }
            free(str);
        }

        sr_free_val(old_value);
        sr_free_val(new_value);
        if (rc != SR_ERR_OK) {
            break;
        }
    }
    sr_free_change_iter(it);

    /* any error refuses the whole change so that the clear text is not stored */
    return (rc == SR_ERR_NOT_FOUND) ? SR_ERR_OK : rc;
}

static int
module_change_cb(sr_session_ctx_t *session, uint32_t sub_id, const char *module_name, const char *xpath, sr_event_t event,
        uint32_t request_id, void *private_data)
{
    (void)sub_id;
    (void)module_name;
    (void)xpath;
    (void)request_id;

    switch (event) {
    case SR_EV_UPDATE:
        return encrypt_changes(session, private_data);
    case SR_EV_DONE:
        return use_secret(session, private_data, 0);
    default:
        return SR_ERR_OK;
    }
}

static void
sigint_handler(int signum)
{
    (void)signum;

    exit_application = 1;
}

int
main(int argc, char **argv)
{
    sr_conn_ctx_t *connection = NULL;
    sr_session_ctx_t *session = NULL;
    sr_subscription_ctx_t *subscription = NULL;
    unsigned char key[KEY_LEN];
    FILE *f;
    size_t key_len;
    int rc = SR_ERR_OK;

    if (argc != 2) {
        printf("%s <file-with-%d-byte-key>\n", argv[0], KEY_LEN);
        return EXIT_FAILURE;
    }

    f = fopen(argv[1], "rb");
    if (!f) {
        perror(argv[1]);
        return EXIT_FAILURE;
    }
    key_len = fread(key, 1, KEY_LEN, f);
    fclose(f);
    if (key_len != KEY_LEN) {
        printf("The key must have %d bytes.\n", KEY_LEN);
        return EXIT_FAILURE;
    }

    /* print every line at once even if the output is redirected */
    setvbuf(stdout, NULL, _IOLBF, 0);

    /* turn logging on */
    sr_log_stderr(SR_LL_WRN);

    /* connect to sysrepo */
    rc = sr_connect(0, &connection);
    if (rc != SR_ERR_OK) {
        goto cleanup;
    }

    /* start session */
    rc = sr_session_start(connection, SR_DS_RUNNING, &session);
    if (rc != SR_ERR_OK) {
        goto cleanup;
    }

    /* subscribe for the changes, the "update" event allows to modify them */
    rc = sr_module_change_subscribe(session, "examples", SECRET_XPATH, module_change_cb, key, 0, SR_SUBSCR_UPDATE,
            &subscription);
    if (rc != SR_ERR_OK) {
        goto cleanup;
    }

    /* the value may have been stored while no one was subscribed */
    rc = use_secret(session, key, 1);
    if (rc != SR_ERR_OK) {
        goto cleanup;
    }

    printf("Encrypting changes of \"%s\".\n", SECRET_XPATH);

    /* loop until ctrl-c is pressed / SIGINT is received */
    signal(SIGINT, sigint_handler);
    signal(SIGPIPE, SIG_IGN);
    while (!exit_application) {
        sleep(1000);
    }

    printf("Application exit requested, exiting.\n");

cleanup:
    sr_disconnect(connection);
    OPENSSL_cleanse(key, KEY_LEN);
    return rc ? EXIT_FAILURE : EXIT_SUCCESS;
}
