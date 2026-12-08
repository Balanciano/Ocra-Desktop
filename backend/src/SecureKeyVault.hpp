#pragma once

#include "SecureMemory.hpp"

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <cstdint>
#include <memory>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>

class SecureKeyVault final {
public:
    explicit SecureKeyVault(QString storagePath);
    ~SecureKeyVault();

    SecureKeyVault(const SecureKeyVault&) = delete;
    SecureKeyVault& operator=(const SecureKeyVault&) = delete;

    bool initialize(QString* error = nullptr);
    QString generate(const QString& purpose, int bytes, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error = nullptr);
    QString migrateLegacy(const QString& purpose, QByteArray& secret, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error = nullptr);
    QString derive(const QString& parentHandle, const QString& purpose, const QByteArray& context, int bytes, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error = nullptr);
    QJsonObject seal(const QString& handle, const QByteArray& plaintext, const QByteArray& aad, QString* error = nullptr);
    QJsonObject wrap(const QString& handle, const QByteArray& wrappingKey, const QByteArray& aad, QString* error = nullptr);
    QString importWrapped(const QString& purpose, const QByteArray& wrappingKey, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, bool persistent, qint64 expiresAt, std::uint64_t maxUses, const QString& label, QString* error = nullptr);
    QByteArray open(const QString& handle, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, QString* error = nullptr);
    QByteArray hmacSha256(const QString& handle, const QByteArray& message, QString* error = nullptr);
    QByteArray publicDigest(const QString& handle, const QByteArray& domain, QString* error = nullptr);
    bool inspectSecret(const QString& handle, const std::function<bool(const std::uint8_t*, std::size_t)>& operation, QString* error = nullptr) const;
    bool useSecret(const QString& handle, const std::function<bool(const std::uint8_t*, std::size_t)>& operation, QString* error = nullptr);
    bool replaceSecret(const QString& handle, QByteArray& secret, QString* error = nullptr);
    QString commitPersistentState(const QString& purpose, const QString& label, QByteArray& secret, const QString& rollbackName, std::uint64_t expectedSequence, const QString& expectedCommitHash, std::uint64_t nextSequence, const QString& nextCommitHash, QString* error = nullptr);
    QString commitPersistentStateAndDestroy(const QString& purpose, const QString& label, QByteArray& secret, const QString& rollbackName, std::uint64_t expectedSequence, const QString& expectedCommitHash, std::uint64_t nextSequence, const QString& nextCommitHash, const QString& destroyHandle, const QString& expectedDestroyPurpose, QString* error = nullptr);
    bool destroy(const QString& handle, QString* error = nullptr);
    std::size_t destroyAll();
    std::size_t lock();
    std::size_t purgeExpired();
    bool contains(const QString& handle) const;
    QString findHandle(const QString& purpose, const QString& label) const;
    QJsonObject status() const;
    QString purposeOf(const QString& handle) const;
    QJsonObject antiRollbackGet(const QString& name, QString* error = nullptr) const;
    bool antiRollbackAdvance(const QString& name, std::uint64_t expectedSequence, const QString& expectedCommitHash, std::uint64_t nextSequence, const QString& nextCommitHash, QString* error = nullptr);

private:
    struct RollbackState {
        std::uint64_t sequence = 0;
        QString commitHash;
    };

    struct Entry {
        QString handle;
        QString purpose;
        QString label;
        qint64 createdAt = 0;
        qint64 expiresAt = 0;
        std::uint64_t maxUses = 0;
        std::uint64_t uses = 0;
        bool persistent = false;
        SecureMemory secret;
    };

    static bool validPurpose(const QString& value);
    static bool validHandle(const QString& value);
    static QString randomHandle(QString* error);
    static QByteArray randomBytes(int size, QString* error);
    static bool randomFill(SecureMemory& output, std::size_t size, QString* error);
    static bool hkdfSha256(const std::uint8_t* secret, std::size_t secretSize, const QByteArray& context, std::uint8_t* output, std::size_t outputBytes, QString* error);
    static bool aesSeal(const std::uint8_t* key, std::size_t keySize, const std::uint8_t* plaintext, std::size_t plaintextSize, const QByteArray& aad, QByteArray* nonce, QByteArray* ciphertext, QByteArray* tag, QString* error);
    static QByteArray aesOpen(const std::uint8_t* key, std::size_t keySize, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, QString* error);
    static bool aesOpenSecure(const std::uint8_t* key, std::size_t keySize, const QByteArray& nonce, const QByteArray& ciphertext, const QByteArray& tag, const QByteArray& aad, SecureMemory* plaintext, QString* error);
    static QByteArray protectMaster(const QByteArray& master, QString* error);
    static QByteArray unprotectMaster(const QByteArray& protectedMaster, QString* error);
    static QByteArray linuxSecretLookup(QString* error);
    static bool linuxSecretStore(const QByteArray& secret, QString* error);
    static bool linuxSecretClear();

    bool ensureMaster(QString* error);
    bool load(QString* error);
    bool save(QString* error) const;
    bool insert(QString handle, const QString& purpose, const QString& label, const std::uint8_t* secret, std::size_t secretSize, bool persistent, qint64 expiresAt, std::uint64_t maxUses, QString* error);
    bool insertSecure(QString handle, const QString& purpose, const QString& label, SecureMemory&& secret, bool persistent, qint64 expiresAt, std::uint64_t maxUses, QString* error);
    Entry* usableEntry(const QString& handle, QString* error);
    const Entry* findEntry(const QString& handle) const;
    bool incrementUse(Entry& entry, QString* error);

    QString storagePath_;
    QString masterPath_;
    SecureMemory master_;
    bool initialized_ = false;
    bool processHardened_ = false;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, std::unique_ptr<Entry>> entries_;
    std::unordered_map<std::string, RollbackState> antiRollback_;
};
