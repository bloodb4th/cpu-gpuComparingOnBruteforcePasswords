#include <iostream>
#include <fstream>
#include <string>
#include <chrono>
#include <cstdint>
#include <cstring>

using namespace std;

uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

void sha256(const uint8_t* msg, size_t len, uint8_t hash[32]) {
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,
        0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
        0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,
        0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
        0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
        0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,
        0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,
        0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
        0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };

    uint8_t block[64] = { 0 };
    memcpy(block, msg, len);
    block[len] = 0x80;
    block[63] = len * 8;

    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (block[i * 4] << 24) | (block[i * 4 + 1] << 16) | (block[i * 4 + 2] << 8) | block[i * 4 + 3];
    for (int i = 16; i < 64; i++)
        w[i] = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10))
        + w[i - 7]
        + (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3))
        + w[i - 16];

    uint32_t a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a;
    uint32_t e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;

    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25))
            + ((e & f) ^ ((~e) & g)) + K[i] + w[i];
        uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22))
            + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    uint32_t H[8] = {
        a + 0x6a09e667,b + 0xbb67ae85,c + 0x3c6ef372,d + 0xa54ff53a,
        e + 0x510e527f,f + 0x9b05688c,g + 0x1f83d9ab,h + 0x5be0cd19
    };

    for (int i = 0; i < 8; i++) {
        hash[i * 4] = (H[i] >> 24) & 0xFF;
        hash[i * 4 + 1] = (H[i] >> 16) & 0xFF;
        hash[i * 4 + 2] = (H[i] >> 8) & 0xFF;
        hash[i * 4 + 3] = H[i] & 0xFF;
    }
}


void indexToPassword(uint64_t index, char* out, int length) {
    const char charset[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (int i = length - 1; i >= 0; i--) {
        out[i] = charset[index % 36];
        index /= 36;
    }
}

int main() {
    cout << "Enter amount of numbers (10, 100, 1000, 10000, 100000, 1000000): ";
    string filename;
    cin >> filename;

    ifstream file(filename+".txt");
    if (!file.is_open()) {
        cout << "Cannot open file\n";
        return 1;
    }

    string line;
    uint8_t hash[32];
    char password[16];     
    int passwordLength = 7;

    auto start = chrono::high_resolution_clock::now();

    while (getline(file, line)) {
        uint64_t index = stoull(line); 
        indexToPassword(index, password, passwordLength);
        sha256((uint8_t*)password, passwordLength, hash);
    }

    auto end = chrono::high_resolution_clock::now();

    cout << "CPU processing time: "
        << chrono::duration<double>(end - start).count()
        << " sec\n";

    return 0;
}
