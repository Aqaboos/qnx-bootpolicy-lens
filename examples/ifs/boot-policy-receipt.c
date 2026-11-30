/* Emit local boot measurements for the BootPolicy Lens QNX lab. */

#include <inttypes.h>
#include <openssl/evp.h>
#include <secpol/secpol.h>
#include <stdio.h>
#include <stdlib.h>

#define POLICY_PATH "/proc/boot/secpol.bin"
#define SHA256_SIZE 32

static int policy_sha256(unsigned char digest[SHA256_SIZE])
{
    FILE *const input = fopen(POLICY_PATH, "rb");
    if (input == NULL) {
        perror(POLICY_PATH);
        return -1;
    }

    EVP_MD_CTX *const context = EVP_MD_CTX_new();
    int ok = context != NULL && EVP_DigestInit_ex(context, EVP_sha256(), NULL) == 1;
    unsigned char buffer[4096];
    int nonempty = 0;
    while (ok) {
        const size_t count = fread(buffer, 1, sizeof(buffer), input);
        if (count == 0) {
            break;
        }
        nonempty = 1;
        ok = EVP_DigestUpdate(context, buffer, count) == 1;
    }

    unsigned int size = 0;
    ok = ok && nonempty && ferror(input) == 0
        && EVP_DigestFinal_ex(context, digest, &size) == 1 && size == SHA256_SIZE;
    EVP_MD_CTX_free(context);
    return fclose(input) == 0 && ok ? 0 : -1;
}

int main(void)
{
    unsigned char digest[SHA256_SIZE];
    uint32_t active_id;
    if (policy_sha256(digest) != 0) {
        fputs("Could not hash " POLICY_PATH "\n", stderr);
        return EXIT_FAILURE;
    }
    if (secpol_get_policy_id(&active_id) != 0) {
        perror("secpol_get_policy_id");
        return EXIT_FAILURE;
    }

    static const char digits[] = "0123456789abcdef";
    char hash_text[2 * SHA256_SIZE + 1];
    for (size_t index = 0; index < sizeof(digest); ++index) {
        hash_text[2 * index] = digits[digest[index] >> 4];
        hash_text[2 * index + 1] = digits[digest[index] & 0x0f];
    }
    hash_text[sizeof(hash_text) - 1] = '\0';
    printf("BOOT_POLICY_V1 sha256=%s policy_id=%08" PRIx32 "\n", hash_text, active_id);
    return EXIT_SUCCESS;
}

