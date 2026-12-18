// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <qt/bpub/dialog.h>

#include <interfaces/node.h>
#include <interfaces/wallet.h>
#include <qt/bitcoinunits.h>
#include <qt/bpub/publisher.h>
#include <qt/guiutil.h>
#include <qt/optionsmodel.h>
#include <qt/walletmodel.h>

#include <QBuffer>
#include <QDialogButtonBox>
#include <QDoubleSpinBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QImage>
#include <QImageReader>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMimeDatabase>
#include <QPainter>
#include <QPushButton>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <exception>
#include <utility>

namespace bpub {
class ImagePreview final : public QFrame
{
public:
    explicit ImagePreview(QWidget* parent) : QFrame(parent)
    {
        setFrameShape(QFrame::StyledPanel);
        setContentsMargins(6, 6, 6, 6);
        setMaximumSize(sizeHint());
        setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Expanding);
    }

    QSize sizeHint() const override { return {520, 350}; }
    QSize minimumSizeHint() const override { return {420, 280}; }

    void setImage(QImage image, const QString& fallback)
    {
        m_image = std::move(image);
        m_fallback = m_image.isNull() ? fallback : QString{};
        setAccessibleDescription(m_fallback);
        update();
    }

protected:
    void paintEvent(QPaintEvent* event) override
    {
        QFrame::paintEvent(event);
        QPainter painter(this);
        const QRect area{contentsRect()};
        painter.setClipRect(area);
        if (m_image.isNull()) {
            painter.setPen(palette().color(QPalette::WindowText));
            painter.drawText(area, Qt::AlignCenter | Qt::TextWordWrap, m_fallback);
            return;
        }

        QRect target{QPoint{}, m_image.size().scaled(area.size(), Qt::KeepAspectRatio)};
        target.moveCenter(area.center());
        painter.setRenderHint(QPainter::SmoothPixmapTransform);
        painter.drawImage(target, m_image);
    }

private:
    QImage m_image;
    QString m_fallback;
};

Dialog::Dialog(WalletModel& model, QWidget* parent)
    : QDialog(parent, GUIUtil::dialog_flags), m_model(&model)
{
    setObjectName(QStringLiteral("bpubImageDialog"));
    setWindowTitle(tr("Publish an Image"));
    setMinimumWidth(440);

    auto* window_layout = new QVBoxLayout(this);
    window_layout->setContentsMargins(0, 0, 0, 0);
    window_layout->setSizeConstraint(QLayout::SetMinimumSize);
    auto* border = new QFrame(this);
    border->setObjectName(QStringLiteral("bpubDialogBorder"));
    border->setFrameShape(QFrame::Box);
    border->setFrameShadow(QFrame::Plain);
    window_layout->addWidget(border);
    auto* layout = new QVBoxLayout(border);
    auto* description = new QLabel(
        tr("Publish a PNG, JPEG, GIF, or WebP image up to %1 KB using BPUB. Large images must fit within the limits for a single funding and reveal pair.")
            .arg(MAX_IMAGE_KB), this);
    description->setWordWrap(true);
    layout->addWidget(description);

    auto* file_form = new QFormLayout;
    auto* browse = new QPushButton(tr("Choose Image…"), this);
    browse->setObjectName(QStringLiteral("bpubChooseImage"));
    m_file_label = new QLabel(tr("No image selected"), this);
    m_file_label->setTextFormat(Qt::PlainText);
    m_file_label->setWordWrap(true);
    file_form->addRow(browse, m_file_label);
    layout->addLayout(file_form);

    m_preview = new ImagePreview(this);
    m_preview->setObjectName(QStringLiteral("bpubImagePreview"));
    m_preview->setAccessibleName(tr("Selected image preview"));
    m_preview->hide();
    auto* preview_layout = new QHBoxLayout;
    preview_layout->addStretch();
    preview_layout->addWidget(m_preview);
    preview_layout->addStretch();
    layout->addLayout(preview_layout, 1);

    m_fee_rate = new QDoubleSpinBox(this);
    m_fee_rate->setObjectName(QStringLiteral("bpubFeeRate"));
    m_fee_rate->setDecimals(3);
    m_fee_rate->setRange(0, 10000);
    m_fee_rate->setSpecialValueText(tr("Automatic"));
    m_fee_rate->setSuffix(tr(" sat/vB"));
    auto* fee_form = new QFormLayout;
    fee_form->addRow(tr("Fee rate"), m_fee_rate);
    layout->addLayout(fee_form);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    auto* retry = buttons->addButton(tr("Retry Saved Reveal…"), QDialogButtonBox::ActionRole);
    m_publish = buttons->addButton(tr("Review and Publish…"), QDialogButtonBox::ActionRole);
    m_publish->setObjectName(QStringLiteral("bpubReview"));
    m_publish->setEnabled(false);
    layout->addWidget(buttons);

    connect(browse, &QPushButton::clicked, this, &Dialog::chooseImage);
    connect(retry, &QPushButton::clicked, this, &Dialog::retryReveal);
    connect(m_publish, &QPushButton::clicked, this, &Dialog::publish);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);

    if (model.wallet().privateKeysDisabled() || model.wallet().hasExternalSigner() || !model.wallet().canGetAddresses()) {
        browse->setEnabled(false);
        m_fee_rate->setEnabled(false);
        description->setText(tr("Publishing requires a wallet that can create addresses and sign locally."));
    }
}

void Dialog::chooseImage()
{
    const QString path{QFileDialog::getOpenFileName(this, tr("Choose an Image"), {},
        tr("Images (*.png *.jpg *.jpeg *.gif *.webp);;All files (*)"))};
    if (path.isEmpty()) return;

    m_image.clear();
    m_file_label->setText(tr("No image selected"));
    m_preview->hide();
    m_publish->setEnabled(false);

    QFile file{path};
    if (!file.open(QIODevice::ReadOnly)) {
        showError(file.errorString());
        return;
    }
    const QByteArray image{file.read(MAX_IMAGE_BYTES + 1)};
    if (file.error() != QFileDevice::NoError) {
        showError(file.errorString());
        return;
    }
    if (image.isEmpty() || static_cast<std::size_t>(image.size()) > MAX_IMAGE_BYTES) {
        showError(tr("The image must be between 1 byte and %1 KB.").arg(MAX_IMAGE_KB));
        return;
    }

    const QString mime{QMimeDatabase{}.mimeTypeForData(image).name()};
    if (mime != QStringLiteral("image/png") && mime != QStringLiteral("image/jpeg") &&
        mime != QStringLiteral("image/gif") && mime != QStringLiteral("image/webp")) {
        showError(tr("Choose a PNG, JPEG, GIF, or WebP image."));
        return;
    }
    m_image = image;
    m_mime = mime.toLatin1();
    m_filename = QFileInfo{path}.fileName();
    m_file_label->setText(tr("%1 (%n byte(s))", nullptr, image.size()).arg(m_filename));
    updatePreview();
    m_publish->setEnabled(true);
}

void Dialog::updatePreview()
{
    constexpr int64_t MAX_PREVIEW_SOURCE_PIXELS{32'000'000};
    QBuffer buffer{&m_image};
    buffer.open(QIODevice::ReadOnly);
    QImageReader reader{&buffer, m_mime.mid(6)}; // Remove the "image/" prefix.
    reader.setAutoTransform(true);

    const QSize source_size{reader.size()};
    QImage thumbnail;
    // Image dimensions can be large even when the file is small.
    if (source_size.isValid() && int64_t{source_size.width()} * source_size.height() <= MAX_PREVIEW_SOURCE_PIXELS) {
        QSize decode_target{m_preview->sizeHint() * m_preview->devicePixelRatioF()};
        if (reader.transformation().testFlag(QImageIOHandler::TransformationRotate90)) decode_target.transpose();
        const QSize decode_size{source_size.scaled(decode_target, Qt::KeepAspectRatio).boundedTo(source_size)};
        if (!decode_size.isEmpty()) reader.setScaledSize(decode_size);
        thumbnail = reader.read();
    }

    m_preview->setImage(std::move(thumbnail), tr("Preview unavailable for this image."));
    m_preview->show();
    layout()->activate();
    const int preferred_width{std::max({580, width(), sizeHint().width()})};
    const int preferred_height{layout()->totalHeightForWidth(preferred_width)};
    resize(preferred_width, std::max(height(), preferred_height));
}

bool Dialog::networkReady()
{
    if (!m_model) return false;
    if (m_model->node().isInitialBlockDownload()) {
        showError(tr("Wait for the node to finish syncing before publishing."));
        return false;
    }
    if (!m_model->node().getNetworkActive()) {
        showError(tr("Enable network activity before publishing."));
        return false;
    }
    return true;
}

void Dialog::publish()
{
    if (m_image.isEmpty() || !networkReady()) return;
    try {
        const auto publication{[&]() -> util::Result<Publication> {
            const auto unlock{m_model->requestUnlock()};
            if (!unlock.isValid()) return util::Error{bilingual_str{}};
            std::optional<CFeeRate> fee_rate;
            if (m_fee_rate->value() > 0) fee_rate.emplace(std::llround(m_fee_rate->value() * 1000));
            return Prepare(m_model->wallet(), m_model->node(), m_image, m_mime, fee_rate);
        }()};
        if (!publication) {
            const auto error{util::ErrorString(publication)};
            if (!error.empty()) showError(QString::fromStdString(error.translated));
            return;
        }

        const auto checked{CheckAcceptance(m_model->node(), *publication)};
        if (!checked) {
            showError(tr("The local node rejected the BPUB transaction pair. %1")
                          .arg(QString::fromStdString(util::ErrorString(checked).translated)));
            return;
        }

        const auto* options{m_model->getOptionsModel()};
        const auto unit{options->getDisplayUnit()};
        const auto amount_font{options->getFontForMoney(unit)};
        const auto amount_row{[&](const QString& label, CAmount amount) {
            return QStringLiteral("<tr><td>%1</td><td align='right'>%2</td></tr>")
                .arg(label.toHtmlEscaped(), BitcoinUnits::formatHtmlWithUnit(amount_font, unit, amount));
        }};
        const CAmount funding_outputs{publication->funding->GetValueOut()};
        const CAmount total_fee{publication->funding_fee + publication->reveal_fee};
        QString summary{QStringLiteral("<p><b>%1</b></p><table cellspacing='6'>")
            .arg(tr("Publish %1?").arg(m_filename).toHtmlEscaped())};
        summary += amount_row(tr("Wallet inputs used"), funding_outputs + publication->funding_fee);
        summary += amount_row(tr("Amount sent to reveal"), funding_outputs - publication->funding_change);
        summary += amount_row(tr("Funding change back to wallet"), publication->funding_change);
        summary += amount_row(tr("Reveal amount back to wallet"), publication->reveal->GetValueOut());
        summary += amount_row(tr("Funding transaction fee"), publication->funding_fee);
        summary += amount_row(tr("Reveal transaction fee"), publication->reveal_fee);
        summary += QStringLiteral("</table><hr /><p><b>%1 &nbsp; %2</b></p>")
            .arg(tr("Total cost after both transactions").toHtmlEscaped(), BitcoinUnits::formatHtmlWithUnit(amount_font, unit, total_fee));

        QMessageBox confirm(QMessageBox::Question, windowTitle(), summary, QMessageBox::Yes | QMessageBox::Cancel, this);
        confirm.setTextFormat(Qt::RichText);
        confirm.setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        confirm.setInformativeText(tr("The wallet will broadcast a funding transaction and then a reveal transaction. "
                                      "The reveal makes the image public. Once confirmed, the image can remain on the blockchain permanently."));
        confirm.setDefaultButton(QMessageBox::Cancel);
        confirm.button(QMessageBox::Yes)->setText(tr("Publish"));
        if (confirm.exec() != QMessageBox::Yes || !networkReady()) return;

        const auto rechecked{CheckAcceptance(m_model->node(), *publication)};
        if (!rechecked) {
            showError(QString::fromStdString(util::ErrorString(rechecked).translated));
            return;
        }

        const QString funding_id{QString::fromStdString(publication->funding->GetHash().GetHex())};
        const QString reveal_id{QString::fromStdString(publication->reveal->GetHash().GetHex())};
        QString status;
        try {
            Commit(m_model->wallet(), *publication);
            status = IsAccepted(m_model->wallet(), publication->reveal->GetHash())
                ? tr("The local node accepted the image reveal.")
                : tr("The transaction pair is saved in this wallet. Use Retry Saved Reveal with the funding transaction ID to try again.");
        } catch (const std::exception& e) {
            status = tr("An error occurred while saving or submitting the transactions. If the funding transaction is in this wallet, "
                        "use Retry Saved Reveal with its transaction ID.\n\n%1").arg(QString::fromUtf8(e.what()));
        }
        QMessageBox result(QMessageBox::Information, windowTitle(),
            tr("%1\n\nFunding transaction ID: %2\nReveal transaction ID: %3").arg(status, funding_id, reveal_id),
            QMessageBox::Ok, this);
        result.setTextFormat(Qt::PlainText);
        result.setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        result.exec();
        accept();
    } catch (const std::exception& e) {
        showError(QString::fromUtf8(e.what()));
    }
}

void Dialog::retryReveal()
{
    if (!networkReady()) return;
    bool ok{false};
    const auto text{QInputDialog::getText(this, tr("Retry Saved Reveal"),
        tr("Enter the funding transaction ID to broadcast its saved image reveal."),
        QLineEdit::Normal, {}, &ok)};
    if (!ok || !networkReady()) return;

    const auto hash{Txid::FromHex(text.trimmed().toStdString())};
    if (!hash) {
        showError(tr("Enter a valid funding transaction ID."));
        return;
    }

    try {
        const auto retried{Retry(m_model->wallet(), m_model->node(), *hash)};
        if (!retried) {
            showError(QString::fromStdString(util::ErrorString(retried).translated));
            return;
        }
        QMessageBox result(QMessageBox::Information, windowTitle(),
            tr("The local node accepted the image reveal.\n\nReveal transaction ID: %1")
                .arg(QString::fromStdString(retried->GetHex())), QMessageBox::Ok, this);
        result.setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        result.exec();
    } catch (const std::exception& e) {
        showError(QString::fromUtf8(e.what()));
    }
}

void Dialog::showError(const QString& message)
{
    QMessageBox error(QMessageBox::Warning, windowTitle(), message, QMessageBox::Ok, this);
    error.setTextFormat(Qt::PlainText);
    error.exec();
}
} // namespace bpub
