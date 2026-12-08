#include "BackendBridge.hpp"

#include <QCoreApplication>
#include <QMetaObject>
#include <QPointer>
#include <QTimer>
#include <iostream>
#include <string>
#include <thread>

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    QCoreApplication::setOrganizationName("Ocra");
    QCoreApplication::setApplicationName("Ocra");
    QCoreApplication::setApplicationVersion("1.0.43");

    BackendBridge bridge;
    QPointer<BackendBridge> bridgeGuard(&bridge);
    QPointer<QCoreApplication> appGuard(&app);
    std::thread([bridgeGuard, appGuard] {
        constexpr std::size_t MaxInputLineBytes = 4U * 1024U * 1024U;
        std::string line;
        line.reserve(4096);
        bool overflow = false;
        auto dispatch = [&] {
            if (overflow) {
                if (bridgeGuard) {
                    QMetaObject::invokeMethod(bridgeGuard.data(), [bridgeGuard] {
                        if (bridgeGuard) {
                            bridgeGuard->reportProtocolError("The desktop shell request exceeded the 4 MiB safety limit");
                        }
                    }, Qt::QueuedConnection);
                }
            } else if (!line.empty() && bridgeGuard) {
                const QByteArray bytes(line.data(), static_cast<qsizetype>(line.size()));
                QMetaObject::invokeMethod(bridgeGuard.data(), [bridgeGuard, bytes] {
                    if (bridgeGuard) {
                        bridgeGuard->processLine(bytes);
                    }
                }, Qt::QueuedConnection);
            }
            line.clear();
            overflow = false;
        };
        char character = 0;
        while (std::cin.get(character)) {
            if (character == '\n') {
                dispatch();
                continue;
            }
            if (character == '\r') {
                continue;
            }
            if (line.size() < MaxInputLineBytes) {
                line.push_back(character);
            } else {
                overflow = true;
            }
        }
        if (!line.empty() || overflow) {
            dispatch();
        }
        if (appGuard) {
            QMetaObject::invokeMethod(appGuard.data(), [] {
                QCoreApplication::quit();
            }, Qt::QueuedConnection);
        }
    }).detach();

    QTimer::singleShot(0, &bridge, &BackendBridge::announceReady);
    return app.exec();
}
