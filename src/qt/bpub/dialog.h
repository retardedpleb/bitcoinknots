// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_QT_BPUB_DIALOG_H
#define BITCOIN_QT_BPUB_DIALOG_H

#include <QByteArray>
#include <QCoreApplication>
#include <QDialog>
#include <QPointer>
#include <QString>

class QDoubleSpinBox;
class QLabel;
class QPushButton;
class WalletModel;

namespace bpub {
class ImagePreview;

class Dialog final : public QDialog
{
    Q_DECLARE_TR_FUNCTIONS(BpubImageDialog)

public:
    explicit Dialog(WalletModel& model, QWidget* parent);

private:
    void chooseImage();
    void updatePreview();
    void publish();
    void retryReveal();
    bool networkReady();
    void showError(const QString& message);

    QPointer<WalletModel> m_model;
    QLabel* m_file_label;
    ImagePreview* m_preview;
    QDoubleSpinBox* m_fee_rate;
    QPushButton* m_publish;
    QByteArray m_image;
    QByteArray m_mime;
    QString m_filename;
};
} // namespace bpub

#endif // BITCOIN_QT_BPUB_DIALOG_H
