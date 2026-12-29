/*
 * Robot Kr crypto (xem kr_crypto.h)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kr_crypto.h"

#include <stdio.h>
#include <string.h>

#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define SIGN_LABEL      "api-sign-v1"
#define WRAP_LABEL      "kr-wrap-v1"
#define KR_PKG_FMT      0x01U
#define KR_PKG_HDR_LEN  9U

static int hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                       uint8_t out[32])
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md == NULL) {
        return -1;
    }
    return mbedtls_md_hmac(md, key, key_len, data, len, out);
}

static void to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char HEX[] = "0123456789abcdef";      /* chữ thường, đúng hợp đồng */

    for (size_t i = 0; i < len; ++i) {
        out[2U * i] = HEX[in[i] >> 4];
        out[2U * i + 1U] = HEX[in[i] & 0x0FU];
    }
    out[2U * len] = '\0';
}

int kr_make_signature(const uint8_t ka[KR_KEY_LEN], const char *method, const char *path,
                      const char *timestamp, const char *nonce,
                      const uint8_t *body, size_t body_len,
                      char out_hex[KR_SIG_HEX_LEN + 1U])
{
    uint8_t sign_key[32];
    uint8_t body_hash[32];
    uint8_t mac[32];
    char body_hex[65];
    char canonical[320];
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    static const uint8_t empty = 0U;
    int n;
    int rc = KR_CRYPTO_ERR_FORMAT;

    if (ka == NULL || method == NULL || path == NULL || timestamp == NULL ||
        nonce == NULL || out_hex == NULL || md == NULL || (body == NULL && body_len != 0U)) {
        return KR_CRYPTO_ERR_FORMAT;
    }
    if (hmac_sha256(ka, KR_KEY_LEN, (const uint8_t *)SIGN_LABEL, strlen(SIGN_LABEL),
                    sign_key) != 0 ||
        mbedtls_md(md, (body != NULL) ? body : &empty, body_len, body_hash) != 0) {
        goto out;
    }
    to_hex(body_hash, sizeof(body_hash), body_hex);

    n = snprintf(canonical, sizeof(canonical), "v1\n%s\n%s\n%s\n%s\n%s",
                 method, path, timestamp, nonce, body_hex);
    if (n < 0 || (size_t)n >= sizeof(canonical)) {
        goto out;
    }
    if (hmac_sha256(sign_key, sizeof(sign_key), (const uint8_t *)canonical, (size_t)n,
                    mac) != 0) {
        goto out;
    }
    to_hex(mac, sizeof(mac), out_hex);
    rc = KR_CRYPTO_OK;

out:
    mbedtls_platform_zeroize(sign_key, sizeof(sign_key));
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return rc;
}

static uint16_t rd_u16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

int kr_unwrap_package(const uint8_t ka[KR_KEY_LEN], const uint8_t *pkg, size_t len,
                      uint16_t robot_num, uint16_t door_num,
                      uint32_t *kd_version, uint8_t kr[KR_KEY_LEN])
{
    uint8_t wrap_key[32];
    mbedtls_gcm_context gcm;
    uint32_t version;
    int rc;

    if (ka == NULL || pkg == NULL || kd_version == NULL || kr == NULL ||
        len != KR_PKG_LEN || pkg[0] != KR_PKG_FMT) {
        return KR_CRYPTO_ERR_FORMAT;
    }
    version = rd_u32(&pkg[5]);
    if (version == 0U) {
        return KR_CRYPTO_ERR_FORMAT;
    }
    if (rd_u16(&pkg[1]) != robot_num || rd_u16(&pkg[3]) != door_num) {
        return KR_CRYPTO_ERR_IDS;
    }
    if (hmac_sha256(ka, KR_KEY_LEN, (const uint8_t *)WRAP_LABEL, strlen(WRAP_LABEL),
                    wrap_key) != 0) {
        return KR_CRYPTO_ERR_FORMAT;
    }

    mbedtls_gcm_init(&gcm);
    rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, wrap_key, 256);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(&gcm, KR_KEY_LEN,
                                      &pkg[9], 12,                  /* nonce */
                                      pkg, KR_PKG_HDR_LEN,          /* AAD = 9 byte đầu */
                                      &pkg[53], 16,                 /* tag */
                                      &pkg[21], kr);                /* ciphertext -> Kr */
    }
    mbedtls_gcm_free(&gcm);
    mbedtls_platform_zeroize(wrap_key, sizeof(wrap_key));
    if (rc != 0) {
        mbedtls_platform_zeroize(kr, KR_KEY_LEN);
        return KR_CRYPTO_ERR_TAG;
    }
    *kd_version = version;
    return KR_CRYPTO_OK;
}

static int b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int kr_base64_decode(const char *in, uint8_t *out, size_t out_max, size_t *out_len)
{
    size_t n;
    size_t o = 0U;

    if (in == NULL || out == NULL || out_len == NULL) {
        return -1;
    }
    n = strlen(in);
    if (n == 0U || (n % 4U) != 0U) {
        return -1;
    }
    for (size_t i = 0U; i < n; i += 4U) {
        int v[4];
        int pad = 0;
        uint32_t t;

        for (size_t j = 0U; j < 4U; ++j) {
            char c = in[i + j];

            if (c == '=') {
                /* '=' chỉ hợp lệ ở 2 vị trí cuối của khối cuối cùng */
                if ((i + 4U) != n || j < 2U) {
                    return -1;
                }
                v[j] = 0;
                pad++;
            } else {
                if (pad != 0 || (v[j] = b64_val(c)) < 0) {
                    return -1;
                }
            }
        }
        t = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) |
            ((uint32_t)v[2] << 6) | (uint32_t)v[3];
        if (o >= out_max) return -1;
        out[o++] = (uint8_t)(t >> 16);
        if (pad < 2) {
            if (o >= out_max) return -1;
            out[o++] = (uint8_t)(t >> 8);
        }
        if (pad < 1) {
            if (o >= out_max) return -1;
            out[o++] = (uint8_t)t;
        }
    }
    *out_len = o;
    return 0;
}