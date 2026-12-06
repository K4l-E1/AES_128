#include <stdio.h>
#include <string.h>
#include "aes_128.h"

static void print_block(const char *label, const uint8_t block[DATA_SIZE])
{
    printf("%s", label);

    for (int i = 0; i < DATA_SIZE; i++)
    {
        printf("%02x", (unsigned int)block[i]);
    }

    printf("\n");
}

int main(void)
{
    // NIST FIPS 197 - Appendix C.1 (AES-128)

    uint8_t key[DATA_SIZE] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f};

    uint8_t plaintext[DATA_SIZE] = {
        0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff};

    const uint8_t expected[DATA_SIZE] = {
        0x69, 0xc4, 0xe0, 0xd8,
        0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80,
        0x70, 0xb4, 0xc5, 0x5a};

    uint8_t ciphertext[DATA_SIZE];

    AESEncrypt(ciphertext, plaintext, key);

    if (memcmp(ciphertext, expected, DATA_SIZE) != 0)
    {
        printf("[FAIL] AES-128 encryption test failed.\n");

        print_block("Expected: ", expected);
        print_block("Got:      ", ciphertext);

        return 1;
    }

    printf("[PASS] AES-128 encryption test passed.\n");
    print_block("Ciphertext: ", ciphertext);

    return 0;
}