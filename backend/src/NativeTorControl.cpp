#include "NativeTorControl.hpp"

#include "SecureMemory.hpp"

#include <QFile>
#include <QHostAddress>
#include <QRegularExpression>
#include <QTcpSocket>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <algorithm>

namespace {
struct Reply {
    int status = 0;
    QString message;
    QHash<QString, QString> values;
    QStringList lines;
};

QByteArray hmacSha256(const QByteArray& key, const QByteArray& value) {
    QByteArray output(EVP_MAX_MD_SIZE, '\0');
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), key.constData(), key.size(), reinterpret_cast<const unsigned char*>(value.constData()), static_cast<std::size_t>(value.size()), reinterpret_cast<unsigned char*>(output.data()), &size)) {
        SecureMemory::cleanse(output.data(), static_cast<std::size_t>(output.size()));
        return {};
    }
    output.resize(static_cast<int>(size));
    return output;
}

bool fixedEqual(const QByteArray& left, const QByteArray& right) {
    return left.size() == right.size() && !left.isEmpty() && CRYPTO_memcmp(left.constData(), right.constData(), static_cast<std::size_t>(left.size())) == 0;
}

bool isLoopbackHost(const QString& value) {
    const QString host = value.trimmed().toLower();
    if (host == QStringLiteral("localhost")) return true;
    QHostAddress address;
    return address.setAddress(host) && address.isLoopback();
}

QString quoteControl(const QString& value) {
    QString output;
    output.reserve(value.size() + 2);
    output += '"';
    for (const QChar character : value) {
        if (character == '\\' || character == '"') output += '\\';
        output += character;
    }
    output += '"';
    return output;
}

class Client final {
public:
    Client(QString host, quint16 port, int timeoutMs) : host_(std::move(host)), port_(port), timeoutMs_(std::clamp(timeoutMs, 1000, 30000)) {}

    bool connect(QString* error) {
        socket_.connectToHost(host_, port_);
        if (!socket_.waitForConnected(timeoutMs_)) {
            if (error) *error = socket_.errorString().isEmpty() ? "The native Tor ControlPort connection timed out" : socket_.errorString();
            return false;
        }
        socket_.setSocketOption(QAbstractSocket::LowDelayOption, 1);
        return true;
    }

    Reply command(const QString& value, QString* error) {
        if (value.isEmpty() || value.size() > 8192 || value.contains('\r') || value.contains('\n')) {
            if (error) *error = "The native Tor ControlPort command is invalid";
            return {};
        }
        const QByteArray request = value.toUtf8() + "\r\n";
        if (socket_.write(request) != request.size() || !socket_.waitForBytesWritten(timeoutMs_)) {
            if (error) *error = socket_.errorString().isEmpty() ? "The native Tor ControlPort command could not be written" : socket_.errorString();
            return {};
        }
        QByteArray buffer;
        QStringList lines;
        while (buffer.size() <= 1024 * 1024) {
            if (!socket_.bytesAvailable() && !socket_.waitForReadyRead(timeoutMs_)) {
                if (error) *error = socket_.errorString().isEmpty() ? "The native Tor ControlPort response timed out" : socket_.errorString();
                return {};
            }
            buffer += socket_.readAll();
            for (;;) {
                const qsizetype end = buffer.indexOf('\n');
                if (end < 0) break;
                QByteArray line = buffer.left(end);
                buffer.remove(0, end + 1);
                if (line.endsWith('\r')) line.chop(1);
                if (line.isEmpty()) continue;
                const QString text = QString::fromUtf8(line);
                lines.append(text);
                if (QRegularExpression(QStringLiteral("^\\d{3} ")).match(text).hasMatch()) return parse(lines, error);
            }
        }
        if (error) *error = "The native Tor ControlPort response exceeded 1 MiB";
        return {};
    }

private:
    Reply parse(const QStringList& lines, QString* error) {
        Reply reply;
        reply.lines = lines;
        QString dataKey;
        QStringList dataLines;
        for (const QString& line : lines) {
            const QRegularExpressionMatch match = QRegularExpression(QStringLiteral("^(\\d{3})([-+ ])(.*)$")).match(line);
            if (!match.hasMatch()) {
                if (!dataKey.isEmpty() && line != ".") dataLines.append(line);
                continue;
            }
            reply.status = match.captured(1).toInt();
            reply.message = match.captured(3);
            const QString separator = match.captured(2);
            const qsizetype equals = reply.message.indexOf('=');
            if (equals > 0) {
                const QString key = reply.message.left(equals);
                const QString value = reply.message.mid(equals + 1);
                if (separator == "+") {
                    dataKey = key;
                    dataLines = value.isEmpty() ? QStringList{} : QStringList{value};
                } else {
                    reply.values.insert(key, value);
                }
            }
        }
        if (!dataKey.isEmpty()) reply.values.insert(dataKey, dataLines.join('\n'));
        if (reply.status < 200 || reply.status >= 300) {
            if (error) *error = QStringLiteral("Tor ControlPort rejected the native command: %1").arg(reply.message.left(512));
            return {};
        }
        return reply;
    }

    QString host_;
    quint16 port_ = 0;
    int timeoutMs_ = 10000;
    QTcpSocket socket_;
};

QByteArray readCookie(const QString& path, QString* error) {
    if (path.isEmpty()) return {};
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        if (error) *error = "The native Tor control cookie could not be read";
        return {};
    }
    QByteArray cookie = file.read(33);
    if (cookie.size() != 32 || !file.atEnd()) {
        SecureMemory::cleanse(cookie.data(), static_cast<std::size_t>(cookie.size()));
        if (error) *error = "The native Tor control cookie must be exactly 32 bytes";
        return {};
    }
    return cookie;
}

QString unescapeCookiePath(QString value) {
    value.replace(QStringLiteral("\\\\"), QStringLiteral("\\"));
    value.replace(QStringLiteral("\\\""), QStringLiteral("\""));
    return value;
}

bool authenticate(Client& client, const QString& configuredCookiePath, const QString& password, QString* error) {
    QString protocolError;
    const Reply protocol = client.command("PROTOCOLINFO 1", &protocolError);
    QSet<QString> methods;
    QString cookiePath = configuredCookiePath;
    if (protocol.status) {
        for (const QString& line : protocol.lines) {
            const QRegularExpressionMatch methodsMatch = QRegularExpression(QStringLiteral("\\bMETHODS=([^\\s]+)"), QRegularExpression::CaseInsensitiveOption).match(line);
            if (methodsMatch.hasMatch()) {
                for (const QString& method : methodsMatch.captured(1).split(',', Qt::SkipEmptyParts)) methods.insert(method.trimmed().toUpper());
            }
            const QRegularExpressionMatch cookieMatch = QRegularExpression(QStringLiteral("\\bCOOKIEFILE=\"((?:\\\\.|[^\"])*)\""), QRegularExpression::CaseInsensitiveOption).match(line);
            if (cookiePath.isEmpty() && cookieMatch.hasMatch()) cookiePath = unescapeCookiePath(cookieMatch.captured(1));
        }
    }
    QByteArray cookie;
    if (!cookiePath.isEmpty()) {
        QString cookieError;
        cookie = readCookie(cookiePath, &cookieError);
        if (cookie.isEmpty() && configuredCookiePath.size()) {
            if (error) *error = cookieError;
            return false;
        }
    }
    if (!cookie.isEmpty() && methods.contains("SAFECOOKIE")) {
        QByteArray clientNonce(32, '\0');
        if (RAND_bytes(reinterpret_cast<unsigned char*>(clientNonce.data()), clientNonce.size()) != 1) {
            SecureMemory::cleanse(cookie.data(), static_cast<std::size_t>(cookie.size()));
            if (error) *error = "The native Tor SAFECOOKIE nonce could not be generated";
            return false;
        }
        const Reply challenge = client.command(QStringLiteral("AUTHCHALLENGE SAFECOOKIE %1").arg(QString::fromLatin1(clientNonce.toHex())), error);
        const QRegularExpressionMatch serverHashMatch = QRegularExpression(QStringLiteral("\\bSERVERHASH=([0-9A-F]{64})\\b"), QRegularExpression::CaseInsensitiveOption).match(challenge.message);
        const QRegularExpressionMatch serverNonceMatch = QRegularExpression(QStringLiteral("\\bSERVERNONCE=([0-9A-F]{64})\\b"), QRegularExpression::CaseInsensitiveOption).match(challenge.message);
        if (!serverHashMatch.hasMatch() || !serverNonceMatch.hasMatch()) {
            for (QByteArray* value : {&cookie, &clientNonce}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
            if (error && error->isEmpty()) *error = "Tor returned an invalid native SAFECOOKIE challenge";
            return false;
        }
        const QByteArray serverHash = QByteArray::fromHex(serverHashMatch.captured(1).toLatin1());
        const QByteArray serverNonce = QByteArray::fromHex(serverNonceMatch.captured(1).toLatin1());
        const QByteArray material = cookie + clientNonce + serverNonce;
        const QByteArray expected = hmacSha256("Tor safe cookie authentication server-to-controller hash", material);
        if (!fixedEqual(serverHash, expected)) {
            for (QByteArray* value : {&cookie, &clientNonce}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
            if (error) *error = "Tor native SAFECOOKIE server authentication failed";
            return false;
        }
        const QByteArray clientHash = hmacSha256("Tor safe cookie authentication controller-to-server hash", material);
        const Reply authenticated = client.command(QStringLiteral("AUTHENTICATE %1").arg(QString::fromLatin1(clientHash.toHex())), error);
        for (QByteArray* value : {&cookie, &clientNonce}) SecureMemory::cleanse(value->data(), static_cast<std::size_t>(value->size()));
        return authenticated.status != 0;
    }
    if (!cookie.isEmpty() && (methods.isEmpty() || methods.contains("COOKIE"))) {
        const Reply authenticated = client.command(QStringLiteral("AUTHENTICATE %1").arg(QString::fromLatin1(cookie.toHex())), error);
        SecureMemory::cleanse(cookie.data(), static_cast<std::size_t>(cookie.size()));
        return authenticated.status != 0;
    }
    SecureMemory::cleanse(cookie.data(), static_cast<std::size_t>(cookie.size()));
    if (!password.isEmpty() && (methods.isEmpty() || methods.contains("HASHEDPASSWORD"))) return client.command(QStringLiteral("AUTHENTICATE %1").arg(quoteControl(password)), error).status != 0;
    if (methods.isEmpty() || methods.contains("NULL")) return client.command("AUTHENTICATE", error).status != 0;
    if (error) *error = protocolError.isEmpty() ? "Tor ControlPort did not offer native SAFECOOKIE, COOKIE, password, or NULL authentication" : protocolError;
    return false;
}
}

namespace NativeTorControl {
QJsonObject createOnionService(const QString& host, quint16 controlPort, const QString& cookiePath, const QString& password, const QString& keyArgument, quint16 virtualPort, const QString& localHost, quint16 localPort, int timeoutMs, QString* error) {
    if (!isLoopbackHost(host) || !isLoopbackHost(localHost) || !controlPort || !virtualPort || !localPort || keyArgument.isEmpty() || keyArgument.size() > 4096 || keyArgument.contains('\r') || keyArgument.contains('\n')) {
        if (error) *error = "The native onion-service control parameters are invalid";
        return {};
    }
    Client client(host, controlPort, timeoutMs);
    if (!client.connect(error) || !authenticate(client, cookiePath, password, error)) return {};
    const Reply reply = client.command(QStringLiteral("ADD_ONION %1 Flags=Detach Port=%2,%3:%4").arg(keyArgument).arg(virtualPort).arg(localHost).arg(localPort), error);
    const QString serviceId = reply.values.value("ServiceID").trimmed().toLower();
    const QString privateKey = reply.values.value("PrivateKey").trimmed();
    if (!QRegularExpression(QStringLiteral("^[a-z2-7]{56}$")).match(serviceId).hasMatch()) {
        if (error) *error = "Tor did not return a valid native v3 onion-service identifier";
        return {};
    }
    if (keyArgument.startsWith("NEW:") && !QRegularExpression(QStringLiteral("^ED25519-V3:[A-Za-z0-9+/=]+$")).match(privateKey).hasMatch()) {
        if (error) *error = "Tor did not return a reusable native v3 onion-service credential";
        return {};
    }
    return {{"serviceId", serviceId}, {"onionAddress", serviceId + ".onion"}, {"privateKey", privateKey}, {"virtualPort", static_cast<int>(virtualPort)}, {"localPort", static_cast<int>(localPort)}, {"localHost", localHost}};
}
}
