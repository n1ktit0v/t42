// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef VPNPAGE_H
#define VPNPAGE_H

#include <QWidget>

#include <atomic>
#include <string>
#include <thread>
#include <vector>

#include "vpnproto.h"

class QCheckBox;
class QComboBox;
class QDoubleSpinBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
class QTimer;
class WalletModel;
class CVpnNode;
class CVpnSshTunnel;

/**
 * VPN marketplace page: client side (node table, payment address, connect
 * to SOCKS5 on 127.0.0.1) and node side (serve VPN for 42, pending
 * sessions). Built in code, no .ui file.
 */
class VpnPage : public QWidget
{
    Q_OBJECT

public:
    explicit VpnPage(QWidget* parent = 0);
    void setModel(WalletModel* model);

private slots:
    void onAddAnnounce();
    void onConnect();
    void onDisconnect();
    void onNodeToggle();
    void onShowAnnounce();
    void onPoll();
    void onAddressBookChanged();

private:
    void refreshNodeTable();
    void refreshSessionsTable();
    void refreshAddressCombos();

    WalletModel* walletModel;

    // client
    QTableWidget* nodesTable;
    QPushButton* addButton;
    QComboBox* payAddressCombo;
    QPushButton* connectButton;
    QPushButton* disconnectButton;
    QLabel* clientStatusLabel;

    // node
    QCheckBox* serveCheck;
    QDoubleSpinBox* priceSpin;
    QLineEdit* ctrlPortEdit;
    QLineEdit* sshPortEdit;
    QLineEdit* tlsPortEdit;
    QComboBox* nodeAddressCombo;
    QPushButton* nodeButton;
    QPushButton* announceButton;
    QTableWidget* sessionsTable;
    QLabel* nodeStatusLabel;

    QTimer* pollTimer;

    std::vector<CVpnAnnounce> nodes;

    CVpnSshTunnel* tunnel;
    std::thread worker;
    std::atomic<bool> workerBusy;
    std::string clientStatus;

    CVpnNode* node;
};

#endif
