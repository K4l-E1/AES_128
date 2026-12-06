# AES-128 in C

A lightweight implementation of the **AES-128 block cipher** written from scratch in C, developed as part of a cryptography course.

The project implements the core AES encryption algorithm, including its round transformations and key expansion, without relying on an external cryptographic library.

## Features

- AES-128 encryption of a 128-bit data block.
- 128-bit encryption key.
- 10 encryption rounds.
- Key expansion (AES-128 key schedule).
- Finite field arithmetic over GF(2⁸).
- NIST AES S-box and round constants.
- Modular implementation of the AES transformations.

### Implemented transformations

| Transformation | Description |
|---|---|
| `SubBytes` | Non-linear byte substitution using the AES S-box |
| `ShiftRows` | Cyclic left shifts of the State rows |
| `MixColumns` | Matrix multiplication over GF(2⁸) |
| `AddRoundKey` | XOR operation between the State and the round key |
| `KeyGen` | Generation of the 11 AES-128 round keys |

## Build and run

From the project root directory, compile the implementation and its test:

```bash
clang -std=c11 -Wall -Wextra -Wpedantic -I. \
    aes_128.c aes_tables.c tests/test_aes.c \
    -o test_aes
```

Run the test:

```bash
./test_aes
```

Expected output:

```text
[PASS] AES-128 encryption test passed.
Ciphertext: 69c4e0d86a7b0430d8cdb78070b4c55a
```

## Testing

The implementation is tested against the AES-128 known-answer test vector from **NIST FIPS 197, Appendix C.1**.

The test checks whether the ciphertext produced by `AESEncrypt()` matches the expected result for a known key and plaintext.

### Test vector

**Key (128 bits)**

```text
000102030405060708090a0b0c0d0e0f
```

**Plaintext (128 bits)**

```text
00112233445566778899aabbccddeeff
```

**Expected ciphertext (128 bits)**

```text
69c4e0d86a7b0430d8cdb78070b4c55a
```

The implementation successfully produces the expected ciphertext for this test vector.

## References

- [FIPS 197 — Advanced Encryption Standard (AES), NIST](https://csrc.nist.gov/pubs/fips/197/final)
- [NIST Cryptographic Standards and Guidelines](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines)
