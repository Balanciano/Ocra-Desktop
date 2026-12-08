#include "NativeVaultOperations.hpp"

#include "SecureMemory.hpp"

#include <QCryptographicHash>
#include <QJsonDocument>
#include <QSet>
#include <QStringList>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <algorithm>
#include <memory>

namespace {
using BnPtr = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using BnCtxPtr = std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;
using GroupPtr = std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)>;
using PointPtr = std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

QByteArray base64Url(const QByteArray& value) {
    return value.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
}

QByteArray canonicalMetadata(const QByteArray& domain, const QJsonObject& metadata) {
    return domain + QJsonDocument(metadata).toJson(QJsonDocument::Compact);
}

QByteArray taggedHash(const QByteArray& tag, const QByteArray& message) {
    const QByteArray tagHash = QCryptographicHash::hash(tag, QCryptographicHash::Sha256);
    return QCryptographicHash::hash(tagHash + tagHash + message, QCryptographicHash::Sha256);
}

bool bnTo32(const BIGNUM* value, QByteArray* output) {
    if (!value || !output) return false;
    output->resize(32);
    return BN_bn2binpad(value, reinterpret_cast<unsigned char*>(output->data()), 32) == 32;
}

bool normalizedSecpScalar(const std::uint8_t* secret, std::size_t secretSize, const BIGNUM* order, BN_CTX* context, BIGNUM* scalar) {
    if (!secret || !secretSize || !order || !context || !scalar) return false;
    QByteArray material(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(secretSize));
    if (material.size() != 32) material = QCryptographicHash::hash(material, QCryptographicHash::Sha256);
    BnPtr candidate(BN_bin2bn(reinterpret_cast<const unsigned char*>(material.constData()), material.size(), nullptr), BN_clear_free);
    SecureMemory::cleanse(material.data(), static_cast<std::size_t>(material.size()));
    if (!candidate) return false;
    if (!BN_is_zero(candidate.get()) && BN_cmp(candidate.get(), order) < 0) return BN_copy(scalar, candidate.get()) != nullptr;
    BnPtr reduced(BN_dup(order), BN_clear_free);
    if (!reduced || BN_sub_word(reduced.get(), 1) != 1 || BN_mod(scalar, candidate.get(), reduced.get(), context) != 1 || BN_add_word(scalar, 1) != 1) return false;
    return true;
}

bool secpPublicAndScalar(const std::uint8_t* secret, std::size_t secretSize, QByteArray* publicX, BIGNUM* normalizedScalar, QString* error) {
    GroupPtr group(EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free);
    BnCtxPtr context(BN_CTX_new(), BN_CTX_free);
    BnPtr order(BN_new(), BN_clear_free);
    BnPtr x(BN_new(), BN_clear_free);
    BnPtr y(BN_new(), BN_clear_free);
    BnPtr scalar(BN_new(), BN_clear_free);
    PointPtr point(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
    if (!group || !context || !order || !x || !y || !scalar || !point || EC_GROUP_get_order(group.get(), order.get(), context.get()) != 1 || !normalizedSecpScalar(secret, secretSize, order.get(), context.get(), scalar.get()) || EC_POINT_mul(group.get(), point.get(), scalar.get(), nullptr, nullptr, context.get()) != 1 || EC_POINT_get_affine_coordinates(group.get(), point.get(), x.get(), y.get(), context.get()) != 1) {
        if (error) *error = "The native secp256k1 key operation failed";
        return false;
    }
    if (BN_is_odd(y.get()) && BN_sub(scalar.get(), order.get(), scalar.get()) != 1) {
        if (error) *error = "The native secp256k1 parity normalization failed";
        return false;
    }
    if (!bnTo32(x.get(), publicX) || !BN_copy(normalizedScalar, scalar.get())) {
        if (error) *error = "The native secp256k1 public key could not be encoded";
        return false;
    }
    return true;
}

QByteArray bip340Sign(const std::uint8_t* secret, std::size_t secretSize, const QByteArray& digest, QByteArray* publicX, QString* error) {
    if (digest.size() != 32) {
        if (error) *error = "The Nostr event digest must be exactly 32 bytes";
        return {};
    }
    GroupPtr group(EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free);
    BnCtxPtr context(BN_CTX_new(), BN_CTX_free);
    BnPtr order(BN_new(), BN_clear_free);
    BnPtr scalar(BN_new(), BN_clear_free);
    BnPtr nonce(BN_new(), BN_clear_free);
    BnPtr challenge(BN_new(), BN_clear_free);
    BnPtr signatureScalar(BN_new(), BN_clear_free);
    BnPtr x(BN_new(), BN_clear_free);
    BnPtr y(BN_new(), BN_clear_free);
    PointPtr point(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
    if (!group || !context || !order || !scalar || !nonce || !challenge || !signatureScalar || !x || !y || !point || EC_GROUP_get_order(group.get(), order.get(), context.get()) != 1 || !secpPublicAndScalar(secret, secretSize, publicX, scalar.get(), error)) return {};
    QByteArray scalarBytes;
    if (!bnTo32(scalar.get(), &scalarBytes)) {
        if (error) *error = "The Nostr private scalar could not be encoded";
        return {};
    }
    QByteArray auxiliary(32, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(auxiliary.data()), auxiliary.size()) != 1) {
        SecureMemory::cleanse(scalarBytes.data(), static_cast<std::size_t>(scalarBytes.size()));
        if (error) *error = "The Nostr signing nonce could not be generated";
        return {};
    }
    const QByteArray auxHash = taggedHash("BIP0340/aux", auxiliary);
    QByteArray masked(32, '\0');
    for (int index = 0; index < 32; ++index) masked[index] = scalarBytes[index] ^ auxHash[index];
    QByteArray nonceHash = taggedHash("BIP0340/nonce", masked + *publicX + digest);
    BnPtr nonceCandidate(BN_bin2bn(reinterpret_cast<const unsigned char*>(nonceHash.constData()), nonceHash.size(), nullptr), BN_clear_free);
    bool ok = nonceCandidate && BN_mod(nonce.get(), nonceCandidate.get(), order.get(), context.get()) == 1 && !BN_is_zero(nonce.get()) && EC_POINT_mul(group.get(), point.get(), nonce.get(), nullptr, nullptr, context.get()) == 1 && EC_POINT_get_affine_coordinates(group.get(), point.get(), x.get(), y.get(), context.get()) == 1;
    if (ok && BN_is_odd(y.get())) ok = BN_sub(nonce.get(), order.get(), nonce.get()) == 1;
    QByteArray rBytes;
    if (ok) ok = bnTo32(x.get(), &rBytes);
    QByteArray challengeHash;
    BnPtr challengeCandidate(nullptr, BN_clear_free);
    if (ok) {
        challengeHash = taggedHash("BIP0340/challenge", rBytes + *publicX + digest);
        challengeCandidate.reset(BN_bin2bn(reinterpret_cast<const unsigned char*>(challengeHash.constData()), challengeHash.size(), nullptr));
        ok = challengeCandidate && BN_mod(challenge.get(), challengeCandidate.get(), order.get(), context.get()) == 1 && BN_mod_mul(signatureScalar.get(), challenge.get(), scalar.get(), order.get(), context.get()) == 1 && BN_mod_add(signatureScalar.get(), signatureScalar.get(), nonce.get(), order.get(), context.get()) == 1;
    }
    QByteArray sBytes;
    if (ok) ok = bnTo32(signatureScalar.get(), &sBytes);
    for (QByteArray* value : {&scalarBytes, &auxiliary, &masked, &nonceHash, &challengeHash}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
    if (!ok) {
        if (error) *error = "The native BIP-340 signature operation failed";
        return {};
    }
    return rBytes + sBytes;
}


QByteArray hmacSha256(const QByteArray& key, const QByteArray& data) {
    QByteArray output(32, '\0');
    unsigned int length = 0;
    if (!HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(data.constData()), static_cast<std::size_t>(data.size()), reinterpret_cast<unsigned char*>(output.data()), &length) || length != 32) {
        SecureMemory::cleanse(output.data(), static_cast<std::size_t>(output.size()));
        return {};
    }
    return output;
}

QByteArray hkdfExpandSha256(const QByteArray& prk, const QByteArray& info, int length) {
    if (prk.size() != 32 || length < 1 || length > 255 * 32) return {};
    QByteArray output;
    output.reserve(length);
    QByteArray previous;
    for (int counter = 1; output.size() < length; ++counter) {
        QByteArray input = previous + info + QByteArray(1, static_cast<char>(counter));
        QByteArray block = hmacSha256(prk, input);
        SecureMemory::cleanse(input.data(), static_cast<std::size_t>(input.size()));
        SecureMemory::cleanse(previous.data(), static_cast<std::size_t>(previous.size()));
        if (block.size() != 32) {
            SecureMemory::cleanse(output.data(), static_cast<std::size_t>(output.size()));
            return {};
        }
        output += block;
        previous = block;
        SecureMemory::cleanse(block.data(), static_cast<std::size_t>(block.size()));
    }
    SecureMemory::cleanse(previous.data(), static_cast<std::size_t>(previous.size()));
    output.resize(length);
    return output;
}

QByteArray nip44ConversationKey(const std::uint8_t* secret, std::size_t secretSize, const QString& publicKeyHex, QString* error) {
    const QByteArray publicX = QByteArray::fromHex(publicKeyHex.toLatin1());
    if (publicX.size() != 32 || QString::fromLatin1(publicX.toHex()) != publicKeyHex.toLower()) {
        if (error) *error = "The NIP-44 public key is invalid";
        return {};
    }
    GroupPtr group(EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free);
    BnCtxPtr context(BN_CTX_new(), BN_CTX_free);
    BnPtr order(BN_new(), BN_clear_free);
    BnPtr scalar(BN_new(), BN_clear_free);
    BnPtr sharedXValue(BN_new(), BN_clear_free);
    BnPtr sharedYValue(BN_new(), BN_clear_free);
    PointPtr peer(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
    PointPtr shared(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
    QByteArray compressed(33, '\0');
    compressed[0] = 2;
    std::copy(publicX.cbegin(), publicX.cend(), compressed.begin() + 1);
    bool ok = group && context && order && scalar && sharedXValue && sharedYValue && peer && shared &&
        EC_GROUP_get_order(group.get(), order.get(), context.get()) == 1 &&
        normalizedSecpScalar(secret, secretSize, order.get(), context.get(), scalar.get()) &&
        EC_POINT_oct2point(group.get(), peer.get(), reinterpret_cast<const unsigned char*>(compressed.constData()), static_cast<std::size_t>(compressed.size()), context.get()) == 1 &&
        EC_POINT_is_on_curve(group.get(), peer.get(), context.get()) == 1 &&
        EC_POINT_mul(group.get(), shared.get(), nullptr, peer.get(), scalar.get(), context.get()) == 1 &&
        !EC_POINT_is_at_infinity(group.get(), shared.get()) &&
        EC_POINT_get_affine_coordinates(group.get(), shared.get(), sharedXValue.get(), sharedYValue.get(), context.get()) == 1;
    QByteArray sharedX;
    if (ok) ok = bnTo32(sharedXValue.get(), &sharedX);
    SecureMemory::cleanse(compressed.data(), static_cast<std::size_t>(compressed.size()));
    if (!ok) {
        if (error) *error = "The native NIP-44 ECDH operation failed";
        return {};
    }
    QByteArray conversationKey = hmacSha256(QByteArray("nip44-v2", 8), sharedX);
    SecureMemory::cleanse(sharedX.data(), static_cast<std::size_t>(sharedX.size()));
    if (conversationKey.size() != 32 && error) *error = "The native NIP-44 conversation key could not be derived";
    return conversationKey;
}

int nip44PaddedLength(int length) {
    if (length < 1 || length > 4 * 1024 * 1024) return 0;
    if (length <= 32) return 32;
    int nextPower = 1;
    while (nextPower < length) nextPower <<= 1;
    const int chunk = nextPower <= 256 ? 32 : nextPower / 8;
    return chunk * (((length - 1) / chunk) + 1);
}

QByteArray nip44Pad(const QByteArray& plaintext, QString* error) {
    const int paddedLength = nip44PaddedLength(plaintext.size());
    if (!paddedLength) {
        if (error) *error = "NIP-44 plaintext must contain between 1 byte and 4 MiB";
        return {};
    }
    const int prefixLength = plaintext.size() < 65536 ? 2 : 6;
    QByteArray output(prefixLength + paddedLength, '\0');
    if (prefixLength == 2) {
        output[0] = static_cast<char>((plaintext.size() >> 8) & 0xff);
        output[1] = static_cast<char>(plaintext.size() & 0xff);
    } else {
        const quint32 size = static_cast<quint32>(plaintext.size());
        output[2] = static_cast<char>((size >> 24) & 0xff);
        output[3] = static_cast<char>((size >> 16) & 0xff);
        output[4] = static_cast<char>((size >> 8) & 0xff);
        output[5] = static_cast<char>(size & 0xff);
    }
    std::copy(plaintext.cbegin(), plaintext.cend(), output.begin() + prefixLength);
    return output;
}

QByteArray nip44Unpad(const QByteArray& padded, QString* error) {
    if (padded.size() < 34) {
        if (error) *error = "The NIP-44 padded plaintext is malformed";
        return {};
    }
    const quint16 shortLength = (static_cast<quint8>(padded[0]) << 8) | static_cast<quint8>(padded[1]);
    const int prefixLength = shortLength == 0 ? 6 : 2;
    const quint32 length = shortLength == 0 ?
        (static_cast<quint32>(static_cast<quint8>(padded[2])) << 24) |
        (static_cast<quint32>(static_cast<quint8>(padded[3])) << 16) |
        (static_cast<quint32>(static_cast<quint8>(padded[4])) << 8) |
        static_cast<quint32>(static_cast<quint8>(padded[5])) : shortLength;
    if (!length || length > 4 * 1024 * 1024 || prefixLength + nip44PaddedLength(static_cast<int>(length)) != padded.size() || prefixLength + static_cast<int>(length) > padded.size()) {
        if (error) *error = "The NIP-44 padding is invalid";
        return {};
    }
    for (int index = prefixLength + static_cast<int>(length); index < padded.size(); ++index) {
        if (padded[index] != '\0') {
            if (error) *error = "The NIP-44 padding contains non-zero bytes";
            return {};
        }
    }
    return padded.mid(prefixLength, static_cast<int>(length));
}

QByteArray chacha20Crypt(const QByteArray& key, const QByteArray& nonce, const QByteArray& input, QString* error) {
    if (key.size() != 32 || nonce.size() != 12) return {};
    QByteArray iv(16, '\0');
    std::copy(nonce.cbegin(), nonce.cend(), iv.begin() + 4);
    QByteArray output(input.size() + 16, '\0');
    CipherCtxPtr context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int length = 0;
    int total = 0;
    const bool ok = context && EVP_EncryptInit_ex(context.get(), EVP_chacha20(), nullptr, reinterpret_cast<const unsigned char*>(key.constData()), reinterpret_cast<const unsigned char*>(iv.constData())) == 1 &&
        (input.isEmpty() || EVP_EncryptUpdate(context.get(), reinterpret_cast<unsigned char*>(output.data()), &length, reinterpret_cast<const unsigned char*>(input.constData()), input.size()) == 1) &&
        ((total = length), EVP_EncryptFinal_ex(context.get(), reinterpret_cast<unsigned char*>(output.data()) + total, &length) == 1);
    SecureMemory::cleanse(iv.data(), static_cast<std::size_t>(iv.size()));
    if (!ok) {
        SecureMemory::cleanse(output.data(), static_cast<std::size_t>(output.size()));
        if (error) *error = "The native NIP-44 stream cipher operation failed";
        return {};
    }
    output.resize(total + length);
    return output;
}

bool ed25519Key(const std::uint8_t* secret, std::size_t secretSize, PkeyPtr* key, QByteArray* publicKey, QString* error) {
    QByteArray seed(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(secretSize));
    if (seed.size() != 32) seed = QCryptographicHash::hash(seed, QCryptographicHash::Sha256);
    PkeyPtr value(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char*>(seed.constData()), seed.size()), EVP_PKEY_free);
    SecureMemory::cleanse(seed.data(), static_cast<std::size_t>(seed.size()));
    if (!value) {
        if (error) *error = "The native Ed25519 key operation failed";
        return false;
    }
    publicKey->resize(32);
    std::size_t size = static_cast<std::size_t>(publicKey->size());
    if (EVP_PKEY_get_raw_public_key(value.get(), reinterpret_cast<unsigned char*>(publicKey->data()), &size) != 1 || size != 32) {
        if (error) *error = "The native Ed25519 public key could not be encoded";
        return false;
    }
    *key = std::move(value);
    return true;
}

QByteArray bencodeBytes(const QByteArray& value) {
    return QByteArray::number(value.size()) + ':' + value;
}

QByteArray bep44Signable(const QByteArray& value, quint64 sequence, const QByteArray& salt) {
    QByteArray output;
    if (!salt.isEmpty()) output += "4:salt" + bencodeBytes(salt);
    output += "3:seqi" + QByteArray::number(sequence) + "e1:v" + bencodeBytes(value);
    return output;
}

bool aesGcmSeal(const QByteArray& key, const QByteArray& plaintext, const QByteArray& aad, QByteArray* nonce, QByteArray* ciphertext, QByteArray* tag, QString* error) {
    if (key.size() != 32 || !nonce || !ciphertext || !tag) return false;
    nonce->resize(12);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(nonce->data()), nonce->size()) != 1) {
        if (error) *error = "The group key-package nonce could not be generated";
        return false;
    }
    CipherCtxPtr context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    ciphertext->resize(plaintext.size());
    tag->resize(16);
    int length = 0;
    int total = 0;
    const bool ok = context &&
        EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN, nonce->size(), nullptr) == 1 &&
        EVP_EncryptInit_ex(context.get(), nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.constData()), reinterpret_cast<const unsigned char*>(nonce->constData())) == 1 &&
        (aad.isEmpty() || EVP_EncryptUpdate(context.get(), nullptr, &length, reinterpret_cast<const unsigned char*>(aad.constData()), aad.size()) == 1) &&
        (plaintext.isEmpty() || EVP_EncryptUpdate(context.get(), reinterpret_cast<unsigned char*>(ciphertext->data()), &length, reinterpret_cast<const unsigned char*>(plaintext.constData()), plaintext.size()) == 1) &&
        ((total = length), EVP_EncryptFinal_ex(context.get(), reinterpret_cast<unsigned char*>(ciphertext->data()) + total, &length) == 1) &&
        ((total += length), EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG, tag->size(), tag->data()) == 1);
    if (!ok) {
        SecureMemory::cleanse(ciphertext->data(), static_cast<std::size_t>(ciphertext->size()));
        ciphertext->clear();
        if (error) *error = "The group key package could not be encrypted";
        return false;
    }
    ciphertext->resize(total);
    return true;
}

QByteArray aesGcmOpen(const QByteArray& key, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, QString* error) {
    if (key.size() != 32 || nonce.size() != 12 || tag.size() != 16 || ciphertext.isEmpty() || ciphertext.size() > 4096) {
        if (error) *error = "The group key package is malformed";
        return {};
    }
    CipherCtxPtr context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    QByteArray plaintext(ciphertext.size(), '\0');
    int length = 0;
    int total = 0;
    const bool ok = context &&
        EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN, nonce.size(), nullptr) == 1 &&
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.constData()), reinterpret_cast<const unsigned char*>(nonce.constData())) == 1 &&
        (aad.isEmpty() || EVP_DecryptUpdate(context.get(), nullptr, &length, reinterpret_cast<const unsigned char*>(aad.constData()), aad.size()) == 1) &&
        EVP_DecryptUpdate(context.get(), reinterpret_cast<unsigned char*>(plaintext.data()), &length, reinterpret_cast<const unsigned char*>(ciphertext.constData()), ciphertext.size()) == 1 &&
        ((total = length), EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG, tag.size(), const_cast<char*>(tag.constData())) == 1) &&
        EVP_DecryptFinal_ex(context.get(), reinterpret_cast<unsigned char*>(plaintext.data()) + total, &length) == 1;
    if (!ok) {
        SecureMemory::cleanse(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
        if (error) *error = "The group key package failed authentication";
        return {};
    }
    plaintext.resize(total + length);
    return plaintext;
}

QByteArray eciesKey(const QByteArray& sharedX, const QByteArray& aad) {
    const QByteArray domain("GooglePQShare/AutonomousGroup/NativeECIES/v2\0", static_cast<int>(sizeof("GooglePQShare/AutonomousGroup/NativeECIES/v2\0") - 1));
    return QCryptographicHash::hash(domain + sharedX + aad, QCryptographicHash::Sha256);
}

QJsonObject sealForXOnlyPublicKey(const QByteArray& plaintext, const QString& publicKeyHex, const QByteArray& aad, QString* error) {
    const QByteArray publicX = QByteArray::fromHex(publicKeyHex.toLatin1());
    if (publicX.size() != 32 || QString::fromLatin1(publicX.toHex()) != publicKeyHex.toLower()) {
        if (error) *error = "The group key-package recipient public key is invalid";
        return {};
    }
    GroupPtr group(EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free);
    BnCtxPtr context(BN_CTX_new(), BN_CTX_free);
    BnPtr order(BN_new(), BN_clear_free);
    BnPtr scalar(BN_new(), BN_clear_free);
    BnPtr x(BN_bin2bn(reinterpret_cast<const unsigned char*>(publicX.constData()), publicX.size(), nullptr), BN_clear_free);
    BnPtr sharedXValue(BN_new(), BN_clear_free);
    BnPtr sharedYValue(BN_new(), BN_clear_free);
    PointPtr recipient(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
    PointPtr ephemeral(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
    PointPtr shared(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
    if (!group || !context || !order || !scalar || !x || !sharedXValue || !sharedYValue || !recipient || !ephemeral || !shared ||
        EC_GROUP_get_order(group.get(), order.get(), context.get()) != 1 ||
        EC_POINT_set_compressed_coordinates(group.get(), recipient.get(), x.get(), 0, context.get()) != 1 ||
        EC_POINT_is_on_curve(group.get(), recipient.get(), context.get()) != 1) {
        if (error) *error = "The group key-package recipient point is invalid";
        return {};
    }
    do {
        if (BN_priv_rand_range(scalar.get(), order.get()) != 1) {
            if (error) *error = "The group key-package ephemeral key could not be generated";
            return {};
        }
    } while (BN_is_zero(scalar.get()));
    if (EC_POINT_mul(group.get(), ephemeral.get(), scalar.get(), nullptr, nullptr, context.get()) != 1 ||
        EC_POINT_mul(group.get(), shared.get(), nullptr, recipient.get(), scalar.get(), context.get()) != 1 ||
        EC_POINT_get_affine_coordinates(group.get(), shared.get(), sharedXValue.get(), sharedYValue.get(), context.get()) != 1) {
        if (error) *error = "The group key-package ECDH operation failed";
        return {};
    }
    QByteArray sharedX;
    if (!bnTo32(sharedXValue.get(), &sharedX)) {
        if (error) *error = "The group key-package shared point could not be encoded";
        return {};
    }
    QByteArray key = eciesKey(sharedX, aad);
    QByteArray ephemeralPublic(33, '\0');
    const std::size_t publicSize = EC_POINT_point2oct(group.get(), ephemeral.get(), POINT_CONVERSION_COMPRESSED, reinterpret_cast<unsigned char*>(ephemeralPublic.data()), static_cast<std::size_t>(ephemeralPublic.size()), context.get());
    QByteArray nonce;
    QByteArray ciphertext;
    QByteArray tag;
    const bool sealed = publicSize == 33 && aesGcmSeal(key, plaintext, aad, &nonce, &ciphertext, &tag, error);
    SecureMemory::cleanse(sharedX.data(), static_cast<std::size_t>(sharedX.size()));
    SecureMemory::cleanse(key.data(), static_cast<std::size_t>(key.size()));
    if (!sealed) return {};
    return {
        {"version", 2},
        {"suite", "secp256k1-ecdh-aes-256-gcm-native-v2"},
        {"ephemeralPublicKey", QString::fromLatin1(ephemeralPublic.toHex())},
        {"nonce", QString::fromLatin1(base64Url(nonce))},
        {"ciphertext", QString::fromLatin1(base64Url(ciphertext))},
        {"tag", QString::fromLatin1(base64Url(tag))}
    };
}

QByteArray openForRecipient(SecureKeyVault& vault, const QString& recipientHandle, const QJsonObject& packageValue, const QByteArray& aad, QString* error) {
    if (packageValue.value("version").toInt() != 2 || packageValue.value("suite").toString() != "secp256k1-ecdh-aes-256-gcm-native-v2") {
        if (error) *error = "The native group key package has an unsupported format";
        return {};
    }
    const QByteArray ephemeralPublic = QByteArray::fromHex(packageValue.value("ephemeralPublicKey").toString().toLatin1());
    const QByteArray nonce = QByteArray::fromBase64(packageValue.value("nonce").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    const QByteArray ciphertext = QByteArray::fromBase64(packageValue.value("ciphertext").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    const QByteArray tag = QByteArray::fromBase64(packageValue.value("tag").toString().toLatin1(), QByteArray::Base64UrlEncoding);
    if (ephemeralPublic.size() != 33 || nonce.size() != 12 || tag.size() != 16 || ciphertext.isEmpty() || ciphertext.size() > 4096) {
        if (error) *error = "The native group key package is malformed";
        return {};
    }
    QByteArray key;
    const bool derived = vault.useSecret(recipientHandle, [&](const std::uint8_t* secret, std::size_t secretSize) {
        GroupPtr group(EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free);
        BnCtxPtr context(BN_CTX_new(), BN_CTX_free);
        BnPtr scalar(BN_new(), BN_clear_free);
        BnPtr sharedXValue(BN_new(), BN_clear_free);
        BnPtr sharedYValue(BN_new(), BN_clear_free);
        PointPtr ephemeral(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
        PointPtr shared(group ? EC_POINT_new(group.get()) : nullptr, EC_POINT_free);
        QByteArray ignoredPublic;
        if (!group || !context || !scalar || !sharedXValue || !sharedYValue || !ephemeral || !shared ||
            !secpPublicAndScalar(secret, secretSize, &ignoredPublic, scalar.get(), error) ||
            EC_POINT_oct2point(group.get(), ephemeral.get(), reinterpret_cast<const unsigned char*>(ephemeralPublic.constData()), static_cast<std::size_t>(ephemeralPublic.size()), context.get()) != 1 ||
            EC_POINT_is_on_curve(group.get(), ephemeral.get(), context.get()) != 1 ||
            EC_POINT_mul(group.get(), shared.get(), nullptr, ephemeral.get(), scalar.get(), context.get()) != 1 ||
            EC_POINT_get_affine_coordinates(group.get(), shared.get(), sharedXValue.get(), sharedYValue.get(), context.get()) != 1) return false;
        QByteArray sharedX;
        if (!bnTo32(sharedXValue.get(), &sharedX)) return false;
        key = eciesKey(sharedX, aad);
        SecureMemory::cleanse(sharedX.data(), static_cast<std::size_t>(sharedX.size()));
        return key.size() == 32;
    }, error);
    if (!derived) return {};
    QByteArray plaintext = aesGcmOpen(key, nonce, ciphertext, tag, aad, error);
    SecureMemory::cleanse(key.data(), static_cast<std::size_t>(key.size()));
    return plaintext;
}

QByteArray encodeGroupKeyPackageClear(const QByteArray& contentSecret, const QByteArray& routingSecret, quint64 keyVersion, const QByteArray& setHash, const QByteArray& digest) {
    QByteArray clear("GPQGKP2", 7);
    clear.append(char(1));
    for (int shift = 56; shift >= 0; shift -= 8) clear.append(char((keyVersion >> shift) & 0xff));
    clear.append(contentSecret);
    clear.append(routingSecret);
    clear.append(setHash);
    clear.append(digest);
    return clear;
}

bool decodeGroupKeyPackageClear(const QByteArray& clear, QByteArray* contentSecret, QByteArray* routingSecret, quint64* keyVersion, QByteArray* setHash, QByteArray* digest) {
    if (!contentSecret || !routingSecret || !keyVersion || !setHash || !digest || clear.size() != 144 || clear.left(7) != "GPQGKP2" || static_cast<unsigned char>(clear[7]) != 1) return false;
    quint64 version = 0;
    for (int index = 8; index < 16; ++index) version = (version << 8) | static_cast<unsigned char>(clear[index]);
    *keyVersion = version;
    *contentSecret = clear.mid(16, 32);
    *routingSecret = clear.mid(48, 32);
    *setHash = clear.mid(80, 32);
    *digest = clear.mid(112, 32);
    return true;
}

QByteArray groupKeyDigest(const QByteArray& contentSecret, const QByteArray& routingSecret, const QByteArray& setHash, quint64 keyVersion) {
    const QByteArray domain("GooglePQShare/GroupKeyDigest/v2\0", static_cast<int>(sizeof("GooglePQShare/GroupKeyDigest/v2\0") - 1));
    return QCryptographicHash::hash(domain + contentSecret + routingSecret + setHash + QByteArray::number(keyVersion), QCryptographicHash::Sha256);
}

QByteArray memberSetHash(const QJsonArray& memberSet, QString* error) {
    QStringList members;
    members.reserve(memberSet.size());
    for (const QJsonValue& value : memberSet) {
        const QJsonObject member = value.toObject();
        const QString fingerprint = member.value("fingerprint").toString().trimmed().toUpper();
        const QString publicKey = member.value("publicKey").toString().trimmed().toLower();
        const QByteArray publicBytes = QByteArray::fromHex(publicKey.toLatin1());
        const QByteArray aad = QByteArray::fromBase64(member.value("aad").toString().toLatin1(), QByteArray::Base64UrlEncoding);
        if (fingerprint.isEmpty() || fingerprint.size() > 256 || publicBytes.size() != 32 || QString::fromLatin1(publicBytes.toHex()) != publicKey || aad.isEmpty() || aad.size() > 1024) {
            if (error) *error = "The group key rotation member set is invalid";
            return {};
        }
        members.append(fingerprint + ':' + publicKey);
    }
    members.removeDuplicates();
    std::sort(members.begin(), members.end());
    if (members.isEmpty() || members.size() > 256 || members.size() != memberSet.size()) {
        if (error) *error = "The group key rotation member set is empty, duplicated, or excessive";
        return {};
    }
    return QCryptographicHash::hash(members.join('\n').toUtf8(), QCryptographicHash::Sha256);
}
}

namespace NativeVaultOperations {
QJsonObject nostrPublicKey(SecureKeyVault& vault, const QString& handle, QString* error) {
    QByteArray publicKey;
    const bool ok = vault.useSecret(handle, [&](const std::uint8_t* secret, std::size_t size) {
        BnPtr scalar(BN_new(), BN_clear_free);
        return scalar && secpPublicAndScalar(secret, size, &publicKey, scalar.get(), error);
    }, error);
    return ok ? QJsonObject{{"publicKey", QString::fromLatin1(publicKey.toHex())}} : QJsonObject{};
}

QJsonObject nostrSign(SecureKeyVault& vault, const QString& handle, const QByteArray& digest, QString* error) {
    QByteArray publicKey;
    QByteArray signature;
    const bool ok = vault.useSecret(handle, [&](const std::uint8_t* secret, std::size_t size) {
        signature = bip340Sign(secret, size, digest, &publicKey, error);
        return signature.size() == 64 && publicKey.size() == 32;
    }, error);
    if (!ok) return {};
    return {{"publicKey", QString::fromLatin1(publicKey.toHex())}, {"signature", QString::fromLatin1(signature.toHex())}};
}


QJsonObject deriveNostrSigner(SecureKeyVault& vault, const QString& parentHandle, const QByteArray& context, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    if (context.isEmpty() || context.size() > 4096 || label.size() > 96) {
        if (error) *error = "The Nostr signer derivation context is invalid";
        return {};
    }
    const QByteArray domain("GooglePQShare/Nostr/DerivedSigner/v1\0", static_cast<int>(sizeof("GooglePQShare/Nostr/DerivedSigner/v1\0") - 1));
    const QString handle = vault.derive(parentHandle, "nostr-private", domain + context, 32, persistent, expiresAt, 0, label.left(96), error);
    if (handle.isEmpty()) return {};
    const QJsonObject publicResult = nostrPublicKey(vault, handle, error);
    if (publicResult.isEmpty()) {
        vault.destroy(handle, nullptr);
        return {};
    }
    return {{"handle", handle}, {"publicKey", publicResult.value("publicKey")}, {"contextDigest", QString::fromLatin1(QCryptographicHash::hash(context, QCryptographicHash::Sha256).toHex())}};
}

QJsonObject nip44Encrypt(SecureKeyVault& vault, const QString& handle, const QString& recipientPublicKey, const QByteArray& plaintext, QString* error) {
    if (plaintext.isEmpty() || plaintext.size() > 4 * 1024 * 1024) {
        if (error) *error = "NIP-44 plaintext must contain between 1 byte and 4 MiB";
        return {};
    }
    QByteArray conversationKey;
    QByteArray publicKey;
    const bool ready = vault.useSecret(handle, [&](const std::uint8_t* secret, std::size_t size) {
        BnPtr scalar(BN_new(), BN_clear_free);
        if (!scalar || !secpPublicAndScalar(secret, size, &publicKey, scalar.get(), error)) return false;
        conversationKey = nip44ConversationKey(secret, size, recipientPublicKey, error);
        return conversationKey.size() == 32;
    }, error);
    if (!ready) return {};
    QByteArray nonce(32, '\0');
    QByteArray padded = nip44Pad(plaintext, error);
    if (padded.isEmpty() || RAND_bytes(reinterpret_cast<unsigned char*>(nonce.data()), nonce.size()) != 1) {
        SecureMemory::cleanse(conversationKey.data(), static_cast<std::size_t>(conversationKey.size()));
        SecureMemory::cleanse(padded.data(), static_cast<std::size_t>(padded.size()));
        if (error && error->isEmpty()) *error = "The NIP-44 nonce could not be generated";
        return {};
    }
    QByteArray expanded = hkdfExpandSha256(conversationKey, nonce, 76);
    QByteArray chachaKey = expanded.left(32);
    QByteArray chachaNonce = expanded.mid(32, 12);
    QByteArray hmacKey = expanded.mid(44, 32);
    QByteArray ciphertext = chacha20Crypt(chachaKey, chachaNonce, padded, error);
    QByteArray mac = ciphertext.isEmpty() ? QByteArray{} : hmacSha256(hmacKey, nonce + ciphertext);
    QByteArray raw;
    if (!ciphertext.isEmpty() && mac.size() == 32) raw = QByteArray(1, static_cast<char>(2)) + nonce + ciphertext + mac;
    for (QByteArray* value : {&conversationKey, &nonce, &padded, &expanded, &chachaKey, &chachaNonce, &hmacKey, &ciphertext, &mac}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
    if (raw.isEmpty()) {
        if (error && error->isEmpty()) *error = "The native NIP-44 payload could not be created";
        return {};
    }
    const QString payload = QString::fromLatin1(raw.toBase64());
    SecureMemory::cleanse(raw.data(), static_cast<std::size_t>(raw.size()));
    return {{"publicKey", QString::fromLatin1(publicKey.toHex())}, {"payload", payload}};
}

QByteArray nip44Decrypt(SecureKeyVault& vault, const QString& handle, const QString& senderPublicKey, const QByteArray& payload, QString* error) {
    if (payload.size() < 132 || payload.size() > 8 * 1024 * 1024 || payload.startsWith('#')) {
        if (error) *error = "The NIP-44 payload size or encoding is invalid";
        return {};
    }
    QByteArray raw = QByteArray::fromBase64(payload);
    if (raw.size() < 99 || static_cast<quint8>(raw[0]) != 2 || raw.toBase64() != payload) {
        SecureMemory::cleanse(raw.data(), static_cast<std::size_t>(raw.size()));
        if (error) *error = "The NIP-44 payload is malformed or unsupported";
        return {};
    }
    QByteArray nonce = raw.mid(1, 32);
    QByteArray ciphertext = raw.mid(33, raw.size() - 65);
    QByteArray mac = raw.right(32);
    QByteArray conversationKey;
    const bool ready = vault.useSecret(handle, [&](const std::uint8_t* secret, std::size_t size) {
        conversationKey = nip44ConversationKey(secret, size, senderPublicKey, error);
        return conversationKey.size() == 32;
    }, error);
    if (!ready) {
        for (QByteArray* value : {&raw, &nonce, &ciphertext, &mac}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
        return {};
    }
    QByteArray expanded = hkdfExpandSha256(conversationKey, nonce, 76);
    QByteArray chachaKey = expanded.left(32);
    QByteArray chachaNonce = expanded.mid(32, 12);
    QByteArray hmacKey = expanded.mid(44, 32);
    QByteArray expected = hmacSha256(hmacKey, nonce + ciphertext);
    QByteArray padded;
    QByteArray clear;
    if (expected.size() == 32 && CRYPTO_memcmp(expected.constData(), mac.constData(), 32) == 0) {
        padded = chacha20Crypt(chachaKey, chachaNonce, ciphertext, error);
        if (!padded.isEmpty()) clear = nip44Unpad(padded, error);
    } else if (error) {
        *error = "NIP-44 authentication failed";
    }
    for (QByteArray* value : {&raw, &nonce, &ciphertext, &mac, &conversationKey, &expanded, &chachaKey, &chachaNonce, &hmacKey, &expected, &padded}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
    return clear;
}

QJsonObject dhtPublicKey(SecureKeyVault& vault, const QString& handle, const QByteArray& salt, QString* error) {
    if (salt.size() > 64) {
        if (error) *error = "The BEP44 salt exceeded 64 bytes";
        return {};
    }
    QByteArray publicKey;
    const bool ok = vault.useSecret(handle, [&](const std::uint8_t* secret, std::size_t size) {
        PkeyPtr key(nullptr, EVP_PKEY_free);
        return ed25519Key(secret, size, &key, &publicKey, error);
    }, error);
    if (!ok) return {};
    const QByteArray target = QCryptographicHash::hash(publicKey + salt, QCryptographicHash::Sha1);
    return {{"publicKey", QString::fromLatin1(base64Url(publicKey))}, {"target", QString::fromLatin1(target.toHex())}};
}

QJsonObject dhtSign(SecureKeyVault& vault, const QString& handle, const QByteArray& value, quint64 sequence, const QByteArray& salt, QString* error) {
    if (value.isEmpty() || value.size() > 1000 || salt.size() > 64) {
        if (error) *error = "The BEP44 mutable record exceeded its native bound";
        return {};
    }
    const QByteArray signable = bep44Signable(value, sequence, salt);
    QByteArray publicKey;
    QByteArray signature(64, '\0');
    const bool ok = vault.useSecret(handle, [&](const std::uint8_t* secret, std::size_t size) {
        PkeyPtr key(nullptr, EVP_PKEY_free);
        if (!ed25519Key(secret, size, &key, &publicKey, error)) return false;
        MdCtxPtr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        std::size_t signatureSize = static_cast<std::size_t>(signature.size());
        return context && EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1 && EVP_DigestSign(context.get(), reinterpret_cast<unsigned char*>(signature.data()), &signatureSize, reinterpret_cast<const unsigned char*>(signable.constData()), static_cast<std::size_t>(signable.size())) == 1 && signatureSize == 64;
    }, error);
    if (!ok) {
        SecureMemory::cleanse(signature.data(), static_cast<std::size_t>(signature.size()));
        return {};
    }
    const QByteArray target = QCryptographicHash::hash(publicKey + salt, QCryptographicHash::Sha1);
    return {{"publicKey", QString::fromLatin1(base64Url(publicKey))}, {"signature", QString::fromLatin1(base64Url(signature))}, {"target", QString::fromLatin1(target.toHex())}};
}

QJsonObject deriveGroupTransport(SecureKeyVault& vault, const QString& contentParentHandle, const QString& routingParentHandle, const QByteArray& context, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    if (context.isEmpty() || context.size() > 4096 || label.size() > 96) {
        if (error) *error = "The group transport derivation context is invalid";
        return {};
    }
    const QByteArray contentContext = QByteArray("GooglePQShare/GroupTransport/content/v1\0", static_cast<int>(sizeof("GooglePQShare/GroupTransport/content/v1\0") - 1)) + context;
    const QByteArray routingContext = QByteArray("GooglePQShare/GroupTransport/routing/v1\0", static_cast<int>(sizeof("GooglePQShare/GroupTransport/routing/v1\0") - 1)) + context;
    const QString contentHandle = vault.derive(contentParentHandle, "group-content", contentContext, 32, persistent, expiresAt, 0, label + ":content", error);
    if (contentHandle.isEmpty()) return {};
    const QString routingHandle = vault.derive(routingParentHandle, "group-routing", routingContext, 32, persistent, expiresAt, 0, label + ":routing", error);
    if (routingHandle.isEmpty()) {
        vault.destroy(contentHandle, nullptr);
        return {};
    }
    const QByteArray digest = QCryptographicHash::hash(context, QCryptographicHash::Sha256);
    return {{"contentHandle", contentHandle}, {"routingHandle", routingHandle}, {"contextDigest", QString::fromLatin1(digest.toHex())}};
}

QJsonObject sealGroupPayload(SecureKeyVault& vault, const QString& handle, const QByteArray& plaintext, const QJsonObject& metadata, QString* error) {
    if (plaintext.size() > 3 * 1024 * 1024) {
        if (error) *error = "The group plaintext exceeded 3 MiB";
        return {};
    }
    return vault.seal(handle, plaintext, canonicalMetadata("GooglePQShare/GroupPayload/v1\0", metadata), error);
}

QByteArray openGroupPayload(SecureKeyVault& vault, const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, QString* error) {
    if (ciphertext.size() > 3 * 1024 * 1024) {
        if (error) *error = "The group ciphertext exceeded 3 MiB";
        return {};
    }
    return vault.open(handle, nonce, ciphertext, tag, canonicalMetadata("GooglePQShare/GroupPayload/v1\0", metadata), error);
}

QJsonObject sealHandleForGroup(SecureKeyVault& vault, const QString& groupHandle, const QString& secretHandle, const QJsonObject& metadata, QString* error) {
    if (vault.purposeOf(groupHandle) != "group-content" || vault.purposeOf(secretHandle) != "kem-private") {
        if (error) *error = "Group handle wrapping requires group-content and kem-private handles";
        return {};
    }
    QByteArray clear;
    const bool copied = vault.useSecret(secretHandle, [&](const std::uint8_t* secret, std::size_t size) {
        if (!size || size > 32768) return false;
        clear = QByteArray(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(size));
        return true;
    }, error);
    if (!copied) return {};
    QJsonObject result = vault.seal(groupHandle, clear, canonicalMetadata("GooglePQShare/GroupHandleWrap/v1\0", metadata), error);
    SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
    return result;
}

QJsonObject exportGroupIntroduction(SecureKeyVault& vault, const QString& contentHandle, const QString& routingHandle, const QString& bootstrapKemHandle, QString* error) {
    if (vault.purposeOf(contentHandle) != "group-content" || vault.purposeOf(routingHandle) != "group-routing" || (!bootstrapKemHandle.isEmpty() && vault.purposeOf(bootstrapKemHandle) != "kem-private")) {
        if (error) *error = "Group introduction export requires group-content, group-routing, and optional kem-private handles";
        return {};
    }
    QByteArray content;
    QByteArray routing;
    QByteArray bootstrapKem;
    const bool contentReady = vault.useSecret(contentHandle, [&](const std::uint8_t* secret, std::size_t size) {
        if (size != 32) return false;
        content = QByteArray(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(size));
        return true;
    }, error);
    const bool routingReady = contentReady && vault.useSecret(routingHandle, [&](const std::uint8_t* secret, std::size_t size) {
        if (size != 32) return false;
        routing = QByteArray(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(size));
        return true;
    }, error);
    const bool kemReady = routingReady && (bootstrapKemHandle.isEmpty() || vault.useSecret(bootstrapKemHandle, [&](const std::uint8_t* secret, std::size_t size) {
        if (size != 2400) return false;
        bootstrapKem = QByteArray(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(size));
        return true;
    }, error));
    if (!contentReady || !routingReady || !kemReady) {
        for (QByteArray* value : {&content, &routing, &bootstrapKem}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
        if (error && error->isEmpty()) *error = "A group introduction secret has an invalid native size";
        return {};
    }
    const QString contentEncoded = QString::fromLatin1(base64Url(content));
    const QString routingEncoded = QString::fromLatin1(base64Url(routing));
    const QString kemEncoded = QString::fromLatin1(base64Url(bootstrapKem));
    for (QByteArray* value : {&content, &routing, &bootstrapKem}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
    return {{"mailboxSecret", contentEncoded}, {"mailboxRoutingSecret", routingEncoded}, {"bootstrapKemPrivateKey", kemEncoded}};
}

QString openHandleFromGroup(SecureKeyVault& vault, const QString& groupHandle, const QString& purpose, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    if (vault.purposeOf(groupHandle) != "group-content" || purpose != "kem-private" || ciphertext.isEmpty() || ciphertext.size() > 32768) {
        if (error) *error = "The wrapped group handle is invalid";
        return {};
    }
    QByteArray clear = vault.open(groupHandle, nonce, ciphertext, tag, canonicalMetadata("GooglePQShare/GroupHandleWrap/v1\0", metadata), error);
    if (clear.isEmpty()) return {};
    const QString handle = vault.migrateLegacy(purpose, clear, persistent, expiresAt, 0, label.left(96), error);
    SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
    return handle;
}

bool recoveryExportPurpose(const QString& purpose) {
    static const QSet<QString> allowed{
        "group-content", "group-routing", "mailbox-capability", "nostr-private", "dht-private",
        "offline-delivery", "onion-credential", "kem-private", "transfer-key", "transparency-blinding", "derived", "generic"
    };
    return allowed.contains(purpose);
}

QJsonObject wrapHandleForRecovery(SecureKeyVault& vault, const QString& recoveryHandle, const QString& secretHandle, const QJsonObject& metadata, QString* error) {
    const QString purpose = vault.purposeOf(secretHandle);
    if (vault.purposeOf(recoveryHandle) != "recovery-secret" || !recoveryExportPurpose(purpose)) {
        if (error) *error = "Recovery export requires an authorized secret handle and a recovery-secret handle";
        return {};
    }
    QByteArray clear;
    const bool copied = vault.useSecret(secretHandle, [&](const std::uint8_t* secret, std::size_t size) {
        if (!size || size > 65536) return false;
        clear = QByteArray(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(size));
        return true;
    }, error);
    if (!copied) return {};
    QJsonObject boundMetadata = metadata;
    boundMetadata.insert("purpose", purpose);
    QJsonObject wrapped = vault.seal(recoveryHandle, clear, canonicalMetadata("GooglePQShare/RecoveryHandle/v1\0", boundMetadata), error);
    SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
    if (!wrapped.isEmpty()) wrapped.insert("purpose", purpose);
    return wrapped;
}

QString openHandleFromRecovery(SecureKeyVault& vault, const QString& recoveryHandle, const QString& purpose, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    if (vault.purposeOf(recoveryHandle) != "recovery-secret" || !recoveryExportPurpose(purpose) || ciphertext.isEmpty() || ciphertext.size() > 65536) {
        if (error) *error = "The recovery handle package is invalid";
        return {};
    }
    QJsonObject boundMetadata = metadata;
    boundMetadata.insert("purpose", purpose);
    QByteArray clear = vault.open(recoveryHandle, nonce, ciphertext, tag, canonicalMetadata("GooglePQShare/RecoveryHandle/v1\0", boundMetadata), error);
    if (clear.isEmpty()) return {};
    const QString handle = vault.migrateLegacy(purpose, clear, persistent, expiresAt, 0, label.left(96), error);
    SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
    return handle;
}

QJsonObject wrapRecoveryRecord(SecureKeyVault& vault, const QString& handle, const QByteArray& record, const QJsonObject& metadata, QString* error) {
    if (record.isEmpty() || record.size() > 8 * 1024 * 1024) {
        if (error) *error = "The recovery record exceeded its native bound";
        return {};
    }
    return vault.seal(handle, record, canonicalMetadata("GooglePQShare/RecoveryRecord/v1\0", metadata), error);
}

QByteArray openRecoveryRecord(SecureKeyVault& vault, const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QJsonObject& metadata, QString* error) {
    if (ciphertext.isEmpty() || ciphertext.size() > 8 * 1024 * 1024) {
        if (error) *error = "The encrypted recovery record exceeded its native bound";
        return {};
    }
    return vault.open(handle, nonce, ciphertext, tag, canonicalMetadata("GooglePQShare/RecoveryRecord/v1\0", metadata), error);
}

QJsonObject rotateGroupKey(SecureKeyVault& vault, const QString& oldHandle, const QString& routingHandle, const QJsonArray& memberSet, quint64 governanceEpoch, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    const QByteArray setHash = memberSetHash(memberSet, error);
    if (setHash.isEmpty() || governanceEpoch == 0 || governanceEpoch > 1000000000ULL) return {};
    if (vault.purposeOf(oldHandle) != "group-content" || vault.purposeOf(routingHandle) != "group-routing") {
        if (error) *error = "Group rotation requires group-content and group-routing handles";
        return {};
    }
    const QString newHandle = vault.generate("group-content", 32, persistent, expiresAt, 0, label.left(96), error);
    if (newHandle.isEmpty()) return {};
    QByteArray contentSecret;
    QByteArray routingSecret;
    const bool contentReady = vault.useSecret(newHandle, [&](const std::uint8_t* secret, std::size_t size) {
        if (size != 32) return false;
        contentSecret = QByteArray(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(size));
        return true;
    }, error);
    const bool routingReady = contentReady && vault.useSecret(routingHandle, [&](const std::uint8_t* secret, std::size_t size) {
        if (size != 32) return false;
        routingSecret = QByteArray(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(size));
        return true;
    }, error);
    if (!contentReady || !routingReady) {
        SecureMemory::cleanse(contentSecret.data(), static_cast<std::size_t>(contentSecret.size()));
        SecureMemory::cleanse(routingSecret.data(), static_cast<std::size_t>(routingSecret.size()));
        vault.destroy(newHandle, nullptr);
        return {};
    }
    const QByteArray digest = groupKeyDigest(contentSecret, routingSecret, setHash, governanceEpoch);
    QByteArray clear = encodeGroupKeyPackageClear(contentSecret, routingSecret, governanceEpoch, setHash, digest);
    QJsonObject packages;
    bool ok = true;
    for (const QJsonValue& entry : memberSet) {
        const QJsonObject member = entry.toObject();
        const QString fingerprint = member.value("fingerprint").toString().trimmed().toUpper();
        const QByteArray aad = QByteArray::fromBase64(member.value("aad").toString().toLatin1(), QByteArray::Base64UrlEncoding);
        QJsonObject packageValue = sealForXOnlyPublicKey(clear, member.value("publicKey").toString().trimmed().toLower(), aad, error);
        if (packageValue.isEmpty()) {
            ok = false;
            break;
        }
        packages.insert(fingerprint, packageValue);
    }
    SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
    SecureMemory::cleanse(contentSecret.data(), static_cast<std::size_t>(contentSecret.size()));
    SecureMemory::cleanse(routingSecret.data(), static_cast<std::size_t>(routingSecret.size()));
    if (!ok) {
        vault.destroy(newHandle, nullptr);
        return {};
    }
    return {
        {"newHandle", newHandle},
        {"governanceEpoch", QString::number(governanceEpoch)},
        {"memberSetHash", QString::fromLatin1(setHash.toHex())},
        {"keyDigest", QString::fromLatin1(digest.toHex())},
        {"keyPackages", packages}
    };
}

QJsonObject openGroupKeyPackage(SecureKeyVault& vault, const QString& recipientHandle, const QJsonObject& packageValue, const QByteArray& aad, quint64 expectedKeyVersion, bool persistent, qint64 expiresAt, const QString& label, QString* error) {
    if (vault.purposeOf(recipientHandle) != "nostr-private" || aad.isEmpty() || aad.size() > 1024 || expectedKeyVersion == 0 || expectedKeyVersion > 1000000000ULL) {
        if (error) *error = "The group key-package opening context is invalid";
        return {};
    }
    QByteArray clear = openForRecipient(vault, recipientHandle, packageValue, aad, error);
    QByteArray contentSecret;
    QByteArray routingSecret;
    QByteArray setHash;
    QByteArray digest;
    quint64 keyVersion = 0;
    if (!decodeGroupKeyPackageClear(clear, &contentSecret, &routingSecret, &keyVersion, &setHash, &digest) || keyVersion != expectedKeyVersion || groupKeyDigest(contentSecret, routingSecret, setHash, keyVersion) != digest) {
        SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
        SecureMemory::cleanse(contentSecret.data(), static_cast<std::size_t>(contentSecret.size()));
        SecureMemory::cleanse(routingSecret.data(), static_cast<std::size_t>(routingSecret.size()));
        if (error) *error = "The group key package contained an unexpected key version";
        return {};
    }
    const QString contentHandle = vault.migrateLegacy("group-content", contentSecret, persistent, expiresAt, 0, (label + ":content").left(96), error);
    if (contentHandle.isEmpty()) {
        SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
        SecureMemory::cleanse(routingSecret.data(), static_cast<std::size_t>(routingSecret.size()));
        return {};
    }
    const QString routingHandle = vault.migrateLegacy("group-routing", routingSecret, persistent, expiresAt, 0, (label + ":routing").left(96), error);
    if (routingHandle.isEmpty()) {
        vault.destroy(contentHandle, nullptr);
        SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
        return {};
    }
    SecureMemory::cleanse(clear.data(), static_cast<std::size_t>(clear.size()));
    return {{"contentHandle", contentHandle}, {"routingHandle", routingHandle}, {"keyVersion", QString::number(keyVersion)}, {"memberSetHash", QString::fromLatin1(setHash.toHex())}, {"keyDigest", QString::fromLatin1(digest.toHex())}};
}

QByteArray onionCredential(SecureKeyVault& vault, const QString& handle, QString* error) {
    QByteArray value;
    const bool ok = vault.useSecret(handle, [&](const std::uint8_t* secret, std::size_t size) {
        if (size < 32 || size > 4096) return false;
        value = QByteArray(reinterpret_cast<const char*>(secret), static_cast<qsizetype>(size));
        return value.startsWith("ED25519-V3:") && !value.contains('\r') && !value.contains('\n');
    }, error);
    if (!ok) {
        SecureMemory::cleanse(value.data(), static_cast<std::size_t>(value.size()));
        value.clear();
        if (error && error->isEmpty()) *error = "The onion-service credential is invalid";
    }
    return value;
}
}
