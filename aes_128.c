#include <stdbool.h>
#include <aes_128.h>
#include <aes_tables.c>

void MessageToState(uint8_t state[4][4], uint8_t message[16])
{
    for (int i = 0; i < STATE_ROW_SIZE; i++)
    {
        for (int j = 0; j < STATE_COL_SIZE; j++)
        {
            state[i][j] = message[STATE_ROW_SIZE * j + i];
        }
    }
}

void StateToMessage(uint8_t message[DATA_SIZE], uint8_t state[STATE_ROW_SIZE][STATE_COL_SIZE])
{
    for (int i = 0; i < STATE_ROW_SIZE; i++)
    {
        for (int j = 0; j < STATE_COL_SIZE; j++)
        {
            message[STATE_ROW_SIZE * j + i] = state[i][j];
        }
    }
}

void AddRoundKey(uint8_t state[STATE_ROW_SIZE][STATE_COL_SIZE], uint8_t roundkey[STATE_ROW_SIZE][STATE_COL_SIZE])
{
    for (int i = 0; i < STATE_ROW_SIZE; i++)
    {
        for (int j = 0; j < STATE_COL_SIZE; j++)
        {
            state[i][j] ^= roundkey[i][j];
        }
    }
}

void shift(uint8_t state[STATE_ROW_SIZE][STATE_COL_SIZE], int i)
{
    uint8_t temp = state[i][0];
    state[i][0] = state[i][1];
    state[i][1] = state[i][2];
    state[i][2] = state[i][3];
    state[i][3] = temp;
}

void ShiftRows(uint8_t state[STATE_ROW_SIZE][STATE_COL_SIZE])
{
    // Ligne 2
    shift(state, 1);

    // Ligne3
    shift(state, 2);
    shift(state, 2);

    // Ligne4
    shift(state, 3);
    shift(state, 3);
    shift(state, 3);
}

uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t result = 0;
    bool last = false;

    for (int i = 0; i < 8; i++)
    {
        if (b & 0x1)
        {
            result ^= a;
        }
        if (a & 0x80)
        {
            last = true;
        }
        a *= 2;
        if (last)
            a ^= 0x1b;
        last = false;

        b >>= 1;
    }
    return result;
}

void MCMatrixColumnProduct(uint8_t colonne[STATE_COL_SIZE])
{
    uint8_t new[STATE_COL_SIZE];

    new[0] = gmul(0x02, colonne[0]) ^ gmul(0x03, colonne[1]) ^ colonne[2] ^ colonne[3];
    new[1] = colonne[0] ^ gmul(0x02, colonne[1]) ^ gmul(0x03, colonne[2]) ^ colonne[3];
    new[2] = colonne[0] ^ colonne[1] ^ gmul(0x02, colonne[2]) ^ gmul(0x03, colonne[3]);
    new[3] = gmul(0x03, colonne[0]) ^ colonne[1] ^ colonne[2] ^ gmul(0x02, colonne[3]);

    colonne[0] = new[0];
    colonne[1] = new[1];
    colonne[2] = new[2];
    colonne[3] = new[3];
}

void MixColumns(uint8_t state[STATE_ROW_SIZE][STATE_COL_SIZE])
{
    uint8_t actual[STATE_COL_SIZE];
    for (int i = 0; i < STATE_COL_SIZE; i++)
    {
        actual[0] = state[0][i];
        actual[1] = state[1][i];
        actual[2] = state[2][i];
        actual[3] = state[3][i];

        MCMatrixColumnProduct(actual);
        state[0][i] = actual[0];
        state[1][i] = actual[1];
        state[2][i] = actual[2];
        state[3][i] = actual[3];
    }
}

void SubBytes(uint8_t state[STATE_ROW_SIZE][STATE_COL_SIZE])
{
    for (int i = 0; i < STATE_ROW_SIZE; i++)
    {
        for (int j = 0; j < STATE_COL_SIZE; j++)
        {
            state[i][j] = sboxtab[state[i][j]];
        }
    }
}

void ColumnFill(uint8_t roundkeys[][STATE_ROW_SIZE][STATE_COL_SIZE], int round)
{

    uint8_t last[STATE_COL_SIZE];

    for (int i = 0; i < STATE_COL_SIZE; i++)
    {
        last[i] = roundkeys[round - 1][i][STATE_COL_SIZE - 1];
    }
    uint8_t temp = last[0];
    last[0] = last[1];
    last[1] = last[2];
    last[2] = last[3];
    last[3] = temp;

    for (int i = 0; i < STATE_COL_SIZE; i++)
    {
        last[i] = sboxtab[last[i]];
    }

    last[0] ^= rcon[round - 1];

    for (int i = 0; i < STATE_COL_SIZE; i++)
    {
        roundkeys[round][i][0] = roundkeys[round - 1][i][0] ^ last[i];
    }
}

void OtherColumnsFill(uint8_t roundkeys[][STATE_ROW_SIZE][STATE_COL_SIZE], int round)
{
    for (int i = 0; i < STATE_ROW_SIZE; i++)
    {
        for (int j = 1; j < STATE_COL_SIZE; j++)
        {
            roundkeys[round][i][j] = roundkeys[round - 1][i][j] ^ roundkeys[round][i][j - 1];
        }
    }
}

void GetRoundKey(uint8_t roundkey[STATE_ROW_SIZE][STATE_COL_SIZE], uint8_t roundkeys[][STATE_ROW_SIZE][STATE_COL_SIZE], int round)
{
    for (int i = 0; i < STATE_ROW_SIZE; i++)
    {
        for (int j = 0; j < STATE_COL_SIZE; j++)
        {
            roundkey[i][j] = roundkeys[round][i][j];
        }
    }
}

void KeyGen(uint8_t roundkeys[][STATE_ROW_SIZE][STATE_COL_SIZE], uint8_t master_key[STATE_ROW_SIZE][STATE_COL_SIZE])
{
    for (int i = 0; i < STATE_ROW_SIZE; i++)
    {
        for (int j = 0; j < STATE_COL_SIZE; j++)
        {
            roundkeys[0][i][j] = master_key[i][j];
        }
    }

    for (int k = 1; k < 11; k++)
    {
        ColumnFill(roundkeys, k);
        OtherColumnsFill(roundkeys, k);
    }
}

void AESEncrypt(uint8_t ciphertext[DATA_SIZE], uint8_t plaintext[DATA_SIZE], uint8_t key[DATA_SIZE])
{
    uint8_t state[STATE_ROW_SIZE][STATE_COL_SIZE];
    uint8_t key_m[STATE_ROW_SIZE][STATE_COL_SIZE];
    uint8_t round_keys[ROUND_COUNT + 1][STATE_ROW_SIZE][STATE_COL_SIZE];

    MessageToState(state, plaintext);
    MessageToState(key_m, key);
    KeyGen(round_keys, key_m);

    AddRoundKey(state, round_keys[0]);

    for (int i = 1; i < 10; i++)
    {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(state, round_keys[i]);
    }

    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(state, round_keys[10]);

    StateToMessage(ciphertext, state);
}