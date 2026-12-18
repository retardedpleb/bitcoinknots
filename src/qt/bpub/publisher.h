// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_QT_BPUB_PUBLISHER_H
#define BITCOIN_QT_BPUB_PUBLISHER_H

#include <policy/feerate.h>
#include <primitives/transaction.h>
#include <util/result.h>

#include <cstddef>
#include <optional>

class QByteArray;

namespace interfaces {
class Node;
class Wallet;
} // namespace interfaces

namespace bpub {
inline constexpr std::size_t MAX_IMAGE_KB{200};
inline constexpr std::size_t MAX_IMAGE_BYTES{MAX_IMAGE_KB * 1000};

struct Publication {
    CTransactionRef funding;
    CTransactionRef reveal;
    CAmount funding_fee;
    CAmount reveal_fee;
    CAmount funding_change;
};

util::Result<Publication> Prepare(interfaces::Wallet& wallet, interfaces::Node& node,
                                  const QByteArray& image, const QByteArray& mime,
                                  std::optional<CFeeRate> fee_rate);
util::Result<void> CheckAcceptance(interfaces::Node& node, const Publication& publication);
void Commit(interfaces::Wallet& wallet, const Publication& publication);
util::Result<Txid> Retry(interfaces::Wallet& wallet, interfaces::Node& node, const Txid& funding_id);
bool IsAccepted(interfaces::Wallet& wallet, const Txid& txid);
} // namespace bpub

#endif // BITCOIN_QT_BPUB_PUBLISHER_H
