// Copyright (c) 2025 The 42-coin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "vpnpage.h"

#include "walletmodel.h"
#include "addresstablemodel.h"
#include "guiutil.h"

#include "vpnclient.h"
#include "vpnnode.h"
#include "vpnssh.h"
#include "vpnwallet.h"
#include "vpntls.h"

#include "main.h"
#include "wallet.h"
#include "base58.h"
#include "random.h"
#include "script.h"
#include "util.h"

#include <QAbstractItemView>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QCheckBox>
#include <QComboBox>
#include <QDoubleSpinBox>
#include <QLineEdit>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QVBoxLayout>

#include <ctime>

static CVpnWalletAddressCodec g_vpnCodec;
static CVpnNode* g_vpnNode = NULL;
static CVpnWalletPaymentSource* g_vpnSource = NULL;
static CVpnSshServer* g_vpnSsh = NULL;
static CVpnTlsAcceptor* g_vpnTls = NULL;
static std::string g_vpnTlsCertFp;

VpnPage::VpnPage(QWidget* parent)
    : QWidget(parent), walletModel(0), tunnel(NULL), workerBusy(false), node(NULL)
{
    QVBoxLayout* mainLayout = new QVBoxLayout(this);

    // ---- client ----
    QGroupBox* clientBox = new QGroupBox(tr("VPN client (SOCKS5 on 127.0.0.1:1080)"), this);
    QVBoxLayout* cl = new QVBoxLayout(clientBox);

    nodesTable = new QTableWidget(0, 5, clientBox);
    nodesTable->setHorizontalHeaderLabels(QStringList() << tr("") << tr("Node") << tr("Price, 42/day") << tr("Location") << tr("Status"));
    nodesTable->horizontalHeader()->setStretchLastSection(true);
    nodesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    cl->addWidget(nodesTable);

    QHBoxLayout* row1 = new QHBoxLayout();
    addButton = new QPushButton(tr("Add node from announcement"), clientBox);
    row1->addWidget(addButton);
    row1->addStretch();
    cl->addLayout(row1);

    QHBoxLayout* row2 = new QHBoxLayout();
    row2->addWidget(new QLabel(tr("Pay from address:"), clientBox));
    payAddressCombo = new QComboBox(clientBox);
    payAddressCombo->setEditable(true);
    row2->addWidget(payAddressCombo, 1);
    connectButton = new QPushButton(tr("Connect"), clientBox);
    disconnectButton = new QPushButton(tr("Disconnect"), clientBox);
    disconnectButton->setEnabled(false);
    row2->addWidget(connectButton);
    row2->addWidget(disconnectButton);
    cl->addLayout(row2);

    clientStatusLabel = new QLabel(tr("Disconnected"), clientBox);
    cl->addWidget(clientStatusLabel);
    mainLayout->addWidget(clientBox);

    // ---- node ----
    QGroupBox* nodeBox = new QGroupBox(tr("VPN node (serve VPN for 42)"), this);
    QVBoxLayout* nl = new QVBoxLayout(nodeBox);

    QHBoxLayout* nrow1 = new QHBoxLayout();
    serveCheck = new QCheckBox(tr("Serve VPN"), nodeBox);
    nrow1->addWidget(serveCheck);
    nrow1->addWidget(new QLabel(tr("Price, 42/day:"), nodeBox));
    priceSpin = new QDoubleSpinBox(nodeBox);
    priceSpin->setRange(0.0, 1000000.0);
    priceSpin->setDecimals(8);
    priceSpin->setValue(0.0);
    nrow1->addWidget(priceSpin);
    nrow1->addWidget(new QLabel(tr("Ctrl port:"), nodeBox));
    ctrlPortEdit = new QLineEdit("4243", nodeBox);
    ctrlPortEdit->setMaximumWidth(70);
    nrow1->addWidget(ctrlPortEdit);
    nrow1->addWidget(new QLabel(tr("SSH port:"), nodeBox));
    sshPortEdit = new QLineEdit("2222", nodeBox);
    sshPortEdit->setMaximumWidth(70);
    nrow1->addWidget(sshPortEdit);
    nrow1->addWidget(new QLabel(tr("TLS port (0=off):"), nodeBox));
    tlsPortEdit = new QLineEdit("443", nodeBox);
    tlsPortEdit->setMaximumWidth(70);
    nrow1->addWidget(tlsPortEdit);
    nrow1->addStretch();
    nl->addLayout(nrow1);

    QHBoxLayout* nrow2 = new QHBoxLayout();
    nrow2->addWidget(new QLabel(tr("Receive payments to:"), nodeBox));
    nodeAddressCombo = new QComboBox(nodeBox);
    nodeAddressCombo->setEditable(false);
    nrow2->addWidget(nodeAddressCombo, 1);
    nodeButton = new QPushButton(tr("Start node"), nodeBox);
    nrow2->addWidget(nodeButton);
    announceButton = new QPushButton(tr("Announcement"), nodeBox);
    announceButton->setEnabled(false);
    nrow2->addWidget(announceButton);
    nl->addLayout(nrow2);

    sessionsTable = new QTableWidget(0, 2, nodeBox);
    sessionsTable->setHorizontalHeaderLabels(QStringList() << tr("Session key") << tr("Paid until"));
    sessionsTable->horizontalHeader()->setStretchLastSection(true);
    nl->addWidget(sessionsTable);

    nodeStatusLabel = new QLabel(tr("Node stopped"), nodeBox);
    nl->addWidget(nodeStatusLabel);
    mainLayout->addWidget(nodeBox);

    mainLayout->addStretch();

    connect(addButton, SIGNAL(clicked()), this, SLOT(onAddAnnounce()));
    connect(connectButton, SIGNAL(clicked()), this, SLOT(onConnect()));
    connect(disconnectButton, SIGNAL(clicked()), this, SLOT(onDisconnect()));
    connect(nodeButton, SIGNAL(clicked()), this, SLOT(onNodeToggle()));
    connect(announceButton, SIGNAL(clicked()), this, SLOT(onShowAnnounce()));

    pollTimer = new QTimer(this);
    connect(pollTimer, SIGNAL(timeout()), this, SLOT(onPoll()));
    pollTimer->start(500);
}

void VpnPage::setModel(WalletModel* model)
{
    if (walletModel && walletModel->getAddressTableModel())
    {
        disconnect(walletModel->getAddressTableModel(), SIGNAL(rowsInserted(QModelIndex,int,int)), this, SLOT(onAddressBookChanged()));
        disconnect(walletModel->getAddressTableModel(), SIGNAL(dataChanged(QModelIndex,QModelIndex)), this, SLOT(onAddressBookChanged()));
    }
    walletModel = model;
    if (walletModel)
    {
        connect(walletModel->getAddressTableModel(), SIGNAL(rowsInserted(QModelIndex,int,int)), this, SLOT(onAddressBookChanged()));
        connect(walletModel->getAddressTableModel(), SIGNAL(dataChanged(QModelIndex,QModelIndex)), this, SLOT(onAddressBookChanged()));
        refreshAddressCombos();
    }
}

void VpnPage::onAddressBookChanged()
{
    refreshAddressCombos();
}

void VpnPage::refreshAddressCombos()
{
    if (!walletModel)
        return;
    QString curPay = payAddressCombo->currentText();
    QString curNode = nodeAddressCombo->currentText();
    payAddressCombo->clear();
    nodeAddressCombo->clear();
    AddressTableModel* atm = walletModel->getAddressTableModel();
    for (int row = 0; row < atm->rowCount(QModelIndex()); row++)
    {
        QString addr = atm->data(atm->index(row, AddressTableModel::Address, QModelIndex()), Qt::DisplayRole).toString();
        payAddressCombo->addItem(addr);
        nodeAddressCombo->addItem(addr);
    }
    if (!curPay.isEmpty())
        payAddressCombo->setEditText(curPay);
    if (!curNode.isEmpty())
        nodeAddressCombo->setEditText(curNode);
}

void VpnPage::onAddAnnounce()
{
    bool ok = false;
    QString text = QInputDialog::getText(this, tr("Add VPN node"),
                                         tr("Paste node announcement (vpn42a1....):"),
                                         QLineEdit::Normal, QString(), &ok);
    if (!ok || text.isEmpty())
        return;
    CVpnAnnounce ann;
    if (!AnnounceFromString(text.toStdString(), ann) || !ValidateAnnounce(ann, (int64_t)time(NULL)))
    {
        QMessageBox::warning(this, tr("VPN"), tr("Invalid announcement"));
        return;
    }
    CKeyID keyID;
    if (!VerifyAnnounceSignature(ann, keyID) || g_vpnCodec.EncodeAddress(keyID) != ann.strAddress)
    {
        QMessageBox::warning(this, tr("VPN"), tr("Announcement signature does not match its address"));
        return;
    }
    nodes.push_back(ann);
    refreshNodeTable();
}

void VpnPage::refreshNodeTable()
{
    nodesTable->setRowCount((int)nodes.size());
    for (int i = 0; i < (int)nodes.size(); i++)
    {
        const CVpnAnnounce& a = nodes[i];
        QTableWidgetItem* chk = new QTableWidgetItem();
        chk->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled);
        chk->setCheckState(Qt::Unchecked);
        nodesTable->setItem(i, 0, chk);
        nodesTable->setItem(i, 1, new QTableWidgetItem(QString::fromStdString(a.strHost + ":" + std::to_string(a.nPort))));
        nodesTable->setItem(i, 2, new QTableWidgetItem(QString::number((double)a.nPricePerDay / COIN, 'f', 8)));
        nodesTable->setItem(i, 3, new QTableWidgetItem(QString::fromStdString(a.strLocation)));
        nodesTable->setItem(i, 4, new QTableWidgetItem(tr("available")));
    }
}

void VpnPage::onConnect()
{
    if (!walletModel || workerBusy)
        return;
    if (walletModel->getEncryptionStatus() == WalletModel::Locked)
    {
        QMessageBox::warning(this, tr("VPN"), tr("Unlock the wallet first"));
        return;
    }
    int row = -1;
    for (int i = 0; i < nodesTable->rowCount(); i++)
        if (nodesTable->item(i, 0) && nodesTable->item(i, 0)->checkState() == Qt::Checked)
            row = i;
    if (row < 0 || row >= (int)nodes.size())
    {
        QMessageBox::warning(this, tr("VPN"), tr("Select a node first"));
        return;
    }
    const CVpnAnnounce& ann = nodes[row];
    std::string strPayAddr = payAddressCombo->currentText().toStdString();
    CKeyID payKeyID;
    if (!g_vpnCodec.DecodeAddress(strPayAddr, payKeyID))
    {
        QMessageBox::warning(this, tr("VPN"), tr("Invalid payment address"));
        return;
    }

    std::vector<unsigned char> vchPubKey;
    std::string strPrivB64;
    if (!VpnGetOrCreateSessionKey(walletModel->getWallet(), ann.strHost, vchPubKey, strPrivB64))
    {
        QMessageBox::warning(this, tr("VPN"), tr("Could not create session key"));
        return;
    }

    CVpnAnnounce nodeCopy = ann;
    std::string host = ann.strHost;
    uint16_t sshPort = ann.nPort;
    uint16_t tlsPort = ann.nTlsPort;
    std::string tlsFp = ann.strTlsCertFp;
    std::string payAddr = strPayAddr;
    std::vector<unsigned char> pubKey = vchPubKey;
    std::string privB64 = strPrivB64;
    CWallet* w = walletModel->getWallet();
    workerBusy = true;
    clientStatus = tr("Activating...").toStdString();
    if (worker.joinable())
        worker.join();
    worker = std::thread([this, host, sshPort, payAddr, pubKey, privB64, w, tlsPort, tlsFp]() {
        CVpnWalletSigner signer(w, payAddr);
        CVpnClientConfig cfg;
        cfg.strNodeHost = host;
        cfg.nCtrlPort = 4243;
        cfg.nTlsPort = tlsPort;
        cfg.strTlsCertFp = tlsFp;
        cfg.strPaymentAddress = payAddr;
        cfg.vchSessionKey = pubKey;
        cfg.signer = &signer;
        cfg.codec = &g_vpnCodec;
        CVpnResult res;
        bool ok = CVpnClient::Activate(cfg, res);
        if (!ok || res.nStatus == VPN_STATUS_FAIL)
        {
            clientStatus = std::string("Failed: ") + (ok ? res.strReason : std::string("transport error"));
        }
        else
        {
            CVpnSshTunnel* t = new CVpnSshTunnel();
            bool connOk = tlsPort != 0 ? t->ConnectViaTls(host, tlsPort, tlsFp, privB64)
                                       : t->Connect(host, sshPort, privB64);
            if (!connOk || !t->StartSocks5("127.0.0.1", 1080))
            {
                clientStatus = std::string("SSH/SOCKS5 failed: paid until ") + std::to_string(res.nPaidUntil);
                delete t;
            }
            else
            {
                tunnel = t;
                clientStatus = std::string("Connected via ") + host + " (SOCKS5 127.0.0.1:1080, paid until " +
                               std::to_string(res.nPaidUntil) + ", days=" + std::to_string(res.nDays) + ")";
            }
        }
        workerBusy = false;
    });
    connectButton->setEnabled(false);
}

void VpnPage::onDisconnect()
{
    if (worker.joinable())
        worker.join();
    if (tunnel)
    {
        tunnel->Stop();
        delete tunnel;
        tunnel = NULL;
    }
    clientStatus = tr("Disconnected").toStdString();
    workerBusy = false;
    connectButton->setEnabled(true);
    disconnectButton->setEnabled(false);
}

void VpnPage::onNodeToggle()
{
    if (g_vpnNode)
    {
        // stop
        if (g_vpnTls)
        {
            g_vpnTls->Stop();
            delete g_vpnTls;
            g_vpnTls = NULL;
            g_vpnTlsCertFp.clear();
        }
        if (g_vpnSsh)
        {
            g_vpnSsh->Stop();
            delete g_vpnSsh;
            g_vpnSsh = NULL;
        }
        StopVpnNode();
        delete g_vpnNode;
        g_vpnNode = NULL;
        delete g_vpnSource;
        g_vpnSource = NULL;
        node = NULL;
        nodeButton->setText(tr("Start node"));
        serveCheck->setChecked(false);
        announceButton->setEnabled(false);
        nodeStatusLabel->setText(tr("Node stopped"));
        return;
    }
    if (!walletModel)
        return;
    std::string strAddr = nodeAddressCombo->currentText().toStdString();
    CKeyID nodeKeyID;
    if (!g_vpnCodec.DecodeAddress(strAddr, nodeKeyID))
    {
        QMessageBox::warning(this, tr("VPN"), tr("Invalid receive address"));
        return;
    }
    CBitcoinAddress addrCheck;
    addrCheck.Set(nodeKeyID);
    if (!IsMine(*walletModel->getWallet(), addrCheck))
    {
        QMessageBox::warning(this, tr("VPN"), tr("Receive address is not in this wallet"));
        return;
    }
    if (priceSpin->value() <= 0.0)
    {
        QMessageBox::warning(this, tr("VPN"), tr("Price must be greater than 0"));
        return;
    }
    CVpnNodeConfig cfg;
    cfg.nCtrlPort = (uint16_t)ctrlPortEdit->text().toInt();
    cfg.nPricePerDay = (int64_t)(priceSpin->value() * COIN + 0.5);
    cfg.nodeKeyID = nodeKeyID;
    cfg.strStateFile = (GetDataDir() / "vpn_sessions.dat").string();

    g_vpnSource = new CVpnWalletPaymentSource(walletModel->getWallet(), nodeKeyID, NULL);
    g_vpnNode = new CVpnNode(cfg, g_vpnSource, &g_vpnCodec);
    g_vpnSource->SetRegistry(&g_vpnNode->Sessions());
    node = g_vpnNode;
    if (!StartVpnNode(g_vpnNode))
    {
        QMessageBox::warning(this, tr("VPN"), tr("Control port busy"));
        delete g_vpnNode; g_vpnNode = NULL;
        delete g_vpnSource; g_vpnSource = NULL;
        node = NULL;
        return;
    }
    g_vpnSsh = new CVpnSshServer();
    std::string strHostKey = (GetDataDir() / "vpn_hostkey").string();
    uint16_t nSshPort = (uint16_t)sshPortEdit->text().toInt();
    CVpnNode* nd = g_vpnNode;
    CVpnSshServer::Authorizer auth = [nd](const std::string& strPubKeyB64) {
        return nd->Sessions().HasActiveSession(strPubKeyB64, (int64_t)GetTime());
    };
    if (!g_vpnSsh->Start("0.0.0.0", nSshPort, strHostKey, auth))
    {
        QMessageBox::warning(this, tr("VPN"), tr("SSH port busy"));
        g_vpnSsh->Stop();
        delete g_vpnSsh; g_vpnSsh = NULL;
        StopVpnNode();
        delete g_vpnNode; g_vpnNode = NULL;
        delete g_vpnSource; g_vpnSource = NULL;
        node = NULL;
        return;
    }
    // TLS camouflage (GFW): optional, 0 disables
    uint16_t nTlsPort = (uint16_t)tlsPortEdit->text().toInt();
    if (nTlsPort != 0)
    {
        std::string strCertFile = (GetDataDir() / "vpn_tls_cert.pem").string();
        std::string strKeyFile  = (GetDataDir() / "vpn_tls_key.pem").string();
        if (!VpnTlsEnsureCert(strCertFile, strKeyFile, g_vpnTlsCertFp))
        {
            QMessageBox::warning(this, tr("VPN"), tr("Could not create TLS certificate"));
        }
        else
        {
            g_vpnTls = new CVpnTlsAcceptor();
            if (!g_vpnTls->Start(nTlsPort, strCertFile, strKeyFile, nSshPort, cfg.nCtrlPort))
            {
                QMessageBox::warning(this, tr("VPN"), tr("TLS port busy"));
                delete g_vpnTls; g_vpnTls = NULL;
                g_vpnTlsCertFp.clear();
            }
        }
    }
    nodeButton->setText(tr("Stop node"));
    serveCheck->setChecked(true);
    announceButton->setEnabled(true);
    nodeStatusLabel->setText(tr("Serving: ctrl %1, ssh %2, tls %3, price %4 42/day, addr %5")
                             .arg(cfg.nCtrlPort).arg(nSshPort).arg(tlsPortEdit->text())
                             .arg(priceSpin->value()).arg(QString::fromStdString(strAddr)));
}

void VpnPage::onShowAnnounce()
{
    if (!g_vpnNode || !walletModel)
        return;
    if (walletModel->getEncryptionStatus() == WalletModel::Locked)
    {
        QMessageBox::warning(this, tr("VPN"), tr("Unlock the wallet first (announce is signed with the node key)"));
        return;
    }
    CKeyID nodeKeyID = g_vpnNode->Config().nodeKeyID;
    CKey key;
    if (!walletModel->getWallet()->GetKey(nodeKeyID, key))
    {
        QMessageBox::warning(this, tr("VPN"), tr("Node key not found in wallet"));
        return;
    }
    CVpnAnnounce ann;
    ann.strAddress = g_vpnCodec.EncodeAddress(nodeKeyID);
    bool ok = false;
    QString host = QInputDialog::getText(this, tr("VPN announcement"), tr("Public host/IP of this node:"),
                                         QLineEdit::Normal, QString(), &ok);
    if (!ok || host.isEmpty())
        return;
    ann.strHost = host.toStdString();
    ann.nPort = (uint16_t)sshPortEdit->text().toInt();
    ann.nTlsPort = (uint16_t)tlsPortEdit->text().toInt();
    ann.strTlsCertFp = g_vpnTlsCertFp;
    ann.nPricePerDay = g_vpnNode->Config().nPricePerDay;
    ann.strLocation = g_vpnNode->Config().strLocation;
    ann.nTime = GetTime();
    ann.nTTL = 30 * 24 * 3600;
    ann.nonce = GetRandHash();
    if (!SignAnnounce(key, ann))
    {
        QMessageBox::warning(this, tr("VPN"), tr("Could not sign announcement"));
        return;
    }
    QString text = QString::fromStdString(AnnounceToString(ann));
    QInputDialog::getText(this, tr("VPN announcement"),
                          tr("Publish this signed announcement (copy it):"),
                          QLineEdit::Normal, text, &ok);
}

void VpnPage::refreshSessionsTable()
{
    if (!node)
    {
        sessionsTable->setRowCount(0);
        return;
    }
    std::vector<std::pair<std::string, int64_t> > sessions = node->Sessions().GetSessions();
    sessionsTable->setRowCount((int)sessions.size());
    for (int i = 0; i < (int)sessions.size(); i++)
    {
        QString key = QString::fromStdString(sessions[i].first);
        if (key.size() > 16)
            key = key.left(12) + "...";
        sessionsTable->setItem(i, 0, new QTableWidgetItem(key));
        sessionsTable->setItem(i, 1, new QTableWidgetItem(QString::fromStdString(std::to_string(sessions[i].second))));
    }
}

void VpnPage::onPoll()
{
    clientStatusLabel->setText(QString::fromStdString(clientStatus));
    if (!workerBusy && tunnel)
        disconnectButton->setEnabled(true);
    if (!workerBusy && !tunnel)
        disconnectButton->setEnabled(false);
    refreshSessionsTable();
}
