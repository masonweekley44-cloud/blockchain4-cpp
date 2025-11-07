main.cpp
// file: primitives.hpp
#pragma once
#include <string>
#include <vector>
#include <ctime>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

struct DonationReceipt {
    std::string donor_pubkey_hex;
    uint64_t amount; // smallest unit
    std::string usdt_txid;
    uint8_t target_block;
    uint8_t target_layer;
    uint64_t timestamp;
    uint64_t nonce;
    std::string signature_hex;

    json to_json() const {
        return json{
            {"donor", donor_pubkey_hex},
            {"amount", amount},
            {"usdt_txid", usdt_txid},
            {"target_block", target_block},
            {"target_layer", target_layer},
            {"timestamp", timestamp},
            {"nonce", nonce},
            {"sig", signature_hex}
        };
    }
    std::string serialize_no_sig() const {
        json j = to_json();
        j.erase("sig");
        return j.dump();
    }
};

inline std::string sha256_hex(const std::string &data) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)data.data(), data.size(), hash);
    static const char *hex = "0123456789abcdef";
    std::string out; out.reserve(2*SHA256_DIGEST_LENGTH);
    for(int i=0;i<SHA256_DIGEST_LENGTH;i++){
        out.push_back(hex[hash[i] >> 4]);
        out.push_back(hex[hash[i] & 0xF]);
    }
    return out;
}

// Sign using OpenSSL EC (secp256k1)
inline std::string sign_data_hex(EC_KEY* eckey, const std::string &msg) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char*)msg.data(), msg.size(), hash);

    ECDSA_SIG* sig = ECDSA_do_sign(hash, SHA256_DIGEST_LENGTH, eckey);
    if(!sig) return "";

    const BIGNUM *r, *s;
    ECDSA_SIG_get0(sig, &r, &s);

    char *rhex = BN_bn2hex(r);
    char *shex = BN_bn2hex(s);
    std::string out = std::string(rhex) + ":" + std::string(shex);
    OPENSSL_free(rhex); OPENSSL_free(shex);
    ECDSA_SIG_free(sig);
    return out;
}
