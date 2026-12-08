#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>

class PostCompromiseRatchet final {
public:
    enum class Role {
        Host,
        Joiner
    };

    struct MessageKey {
        bool ok = false;
        QByteArray key;
        std::uint64_t counter = 0;
        std::uint64_t epoch = 0;
        bool skipped = false;
        QString error;
    };

    static constexpr std::uint64_t KemIntervalMessages = 64;
    static constexpr std::uint64_t MaximumSkippedKeys = 128;

    PostCompromiseRatchet() = default;
    ~PostCompromiseRatchet();

    PostCompromiseRatchet(const PostCompromiseRatchet&) = delete;
    PostCompromiseRatchet& operator=(const PostCompromiseRatchet&) = delete;

    bool initialize(const QByteArray& masterKey, const QByteArray& sessionTag, Role role, QString* error = nullptr);
    MessageKey nextSendKey();
    MessageKey receiveKey(std::uint64_t epoch, std::uint64_t counter);
    MessageKey receiveKeyAfterKem(std::uint64_t epoch, std::uint64_t counter, const QByteArray& sharedSecret);
    bool applySendKem(const QByteArray& sharedSecret, QString* error = nullptr);
    QByteArray transientSnapshot(QString* error = nullptr) const;
    bool restoreTransient(const QByteArray& snapshot, QString* error = nullptr);
    bool kemDue() const;
    QByteArray checkpoint(std::uint64_t sequence, const QString& previousCommitHash, QString* commitHash = nullptr, QString* error = nullptr) const;
    bool restore(const QByteArray& checkpointBytes, std::uint64_t protectedSequence, const QString& protectedCommitHash, QString* warning = nullptr, QString* error = nullptr);
    QJsonObject status() const;
    bool resetRequired() const;
    QString resetReason() const;
    void clearResetRequired();

private:
    struct SkippedId {
        std::uint64_t epoch = 0;
        std::uint64_t counter = 0;
        bool operator<(const SkippedId& other) const {
            return epoch < other.epoch || (epoch == other.epoch && counter < other.counter);
        }
    };

    static QByteArray hmacSha256(const QByteArray& key, const QByteArray& value);
    static QByteArray hkdfSha256(const QByteArray& key, const QByteArray& salt, const QByteArray& info, int bytes);
    static QByteArray sha256(const QByteArray& value);
    static QByteArray u64be(std::uint64_t value);
    static QString base64Url(const QByteArray& value);
    static QByteArray decodeBase64Url(const QString& value, int expectedBytes);
    static void cleanse(QByteArray& value);
    static QByteArray canonicalCheckpointBytes(const QJsonObject& object);
    static QByteArray messageKey(const QByteArray& chain, std::uint64_t epoch, std::uint64_t counter);
    static QByteArray nextChainKey(const QByteArray& chain, std::uint64_t epoch, std::uint64_t counter);
    static QByteArray mixKem(const QByteArray& chain, const QByteArray& sharedSecret, std::uint64_t epoch);
    MessageKey receiveCurrentEpoch(std::uint64_t counter);
    bool storeSkippedUntil(std::uint64_t counter, QString* error);
    void setReset(const QString& reason);

    mutable std::mutex mutex_;
    QByteArray sendChain_;
    QByteArray receiveChain_;
    QByteArray sessionTag_;
    Role role_ = Role::Host;
    std::uint64_t sendCounter_ = 0;
    std::uint64_t receiveCounter_ = 0;
    std::uint64_t sendEpoch_ = 0;
    std::uint64_t receiveEpoch_ = 0;
    std::uint64_t lastKemSendCounter_ = 0;
    std::map<SkippedId, QByteArray> skipped_;
    bool initialized_ = false;
    bool resetRequired_ = false;
    QString resetReason_;
};
