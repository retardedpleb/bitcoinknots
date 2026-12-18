// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <qt/bpub/publisher.h>

#include <addresstype.h>
#include <coins.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <interfaces/node.h>
#include <interfaces/wallet.h>
#include <key.h>
#include <node/types.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <script/interpreter.h>
#include <script/solver.h>
#include <univalue.h>
#include <wallet/coincontrol.h>
#include <wallet/wallet.h>

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <array>
#include <set>
#include <vector>

namespace bpub {
namespace {
constexpr int CHUNK_BYTES{31};
constexpr int CHUNKS_PER_SCRIPT{10};
constexpr int HEADER_BYTES{48};
constexpr int MAX_SIGNATURE_BYTES{72};
constexpr CAmount MIN_FUNDING_OUTPUT{547}; // BPUB padv3 reference floor, in satoshis.
constexpr char SAVED_REVEAL[]{"bpub_reveal"};

void Mask(QByteArray& data)
{
    constexpr std::array<unsigned char, 4> mask{0x53, 0x6a, 0x19, 0xa1};
    for (int i = 0; i < data.size(); ++i) {
        data[i] = static_cast<char>(static_cast<unsigned char>(data.at(i)) ^ mask[i % mask.size()]);
    }
}

QByteArray Deflate(const QByteArray& data)
{
    // qCompress adds a four-byte size, a two-byte zlib header and a four-byte Adler-32.
    const QByteArray wrapped{qCompress(data, 9)};
    return wrapped.size() > 10 ? wrapped.mid(6, wrapped.size() - 10) : QByteArray{};
}

QByteArray Encode(const QByteArray& image, const QByteArray& mime)
{
    QByteArray metadata{Deflate(QJsonDocument{QJsonObject{{QStringLiteral("mime"), QString::fromLatin1(mime)}}}.toJson(QJsonDocument::Compact))};
    const QByteArray compressed{Deflate(image)};
    const bool use_compression{!compressed.isEmpty() && compressed.size() < image.size()};
    QByteArray body{use_compression ? compressed : image};

    // BPUB v5 stores lengths in big endian, followed by masked raw DEFLATE metadata and payload.
    QByteArray frame(HEADER_BYTES, '\0');
    auto* header{reinterpret_cast<unsigned char*>(frame.data())};
    WriteBE32(header, HEADER_BYTES - 4 + metadata.size() + body.size());
    header[4] = 5;
    header[5] = (metadata.isEmpty() ? 0 : 2) | (use_compression ? 1 : 0);
    WriteBE64(header + 6, image.size());
    CSHA256{}.Write(reinterpret_cast<const unsigned char*>(image.constData()), image.size()).Finalize(header + 14);
    WriteBE16(header + 46, metadata.size());
    Mask(metadata);
    Mask(body);
    frame.append(metadata);
    frame.append(body);
    return frame;
}

std::vector<CScript> BuildScripts(const QByteArray& frame, const CPubKey& owner)
{
    std::vector<CScript> scripts;
    std::set<CScript> unique_scripts;
    for (int offset = 0; offset < frame.size();) {
        std::vector<std::vector<unsigned char>> keys;
        for (; keys.size() < CHUNKS_PER_SCRIPT && offset < frame.size(); offset += CHUNK_BYTES) {
            std::vector<unsigned char> key(CPubKey::COMPRESSED_SIZE);
            key[0] = 2;
            std::copy_n(frame.constData() + offset, std::min<int>(CHUNK_BYTES, frame.size() - offset), key.begin() + 1);
            // Curve validation leaves the 31 data bytes untouched.
            while (!CPubKey{key}.IsFullyValid() && key.back() < 255) ++key.back();
            if (!CPubKey{key}.IsFullyValid()) return {};
            keys.push_back(std::move(key));
        }

        // Repeated data must still produce distinct funding outputs. Vary only the nonce
        // and parity of the first data key, which the BPUB decoder discards.
        auto& first{keys.front()};
        bool inserted{false};
        for (unsigned int attempt = 0; attempt < 512; ++attempt) {
            first[0] = 2 + attempt / 256;
            first.back() = static_cast<unsigned char>(attempt);
            if (!CPubKey{first}.IsFullyValid()) continue;

            CScript script;
            script << OP_1;
            for (const auto& key : keys) script << key;
            script << ToByteVector(owner) << CScript::EncodeOP_N(keys.size() + 1)
                   << OP_CHECKMULTISIG << OP_1 << OP_EQUAL;
            if (!unique_scripts.insert(script).second) continue;
            scripts.push_back(std::move(script));
            inserted = true;
            break;
        }
        if (!inserted) return {};
    }
    return scripts;
}

util::Error RpcError(const UniValue& error)
{
    const auto& message{error["message"]};
    return util::Error{Untranslated(message.isStr() ? message.get_str() : error.write())};
}
} // namespace

util::Result<Publication> Prepare(interfaces::Wallet& wallet, interfaces::Node& node,
                                  const QByteArray& image, const QByteArray& mime,
                                  std::optional<CFeeRate> fee_rate)
{
    if (image.isEmpty() || static_cast<std::size_t>(image.size()) > MAX_IMAGE_BYTES) {
        return util::Error{strprintf(_("The image must be between 1 byte and %u KB."), MAX_IMAGE_KB)};
    }

    CKey control_key;
    control_key.MakeNewKey(/*fCompressed=*/true);
    const auto scripts{BuildScripts(Encode(image, mime), control_key.GetPubKey())};
    if (scripts.empty()) return util::Error{_("Unable to encode the image as BPUB.")};

    const auto destination{wallet.getNewDestination(wallet.getDefaultAddressType(), "")};
    if (!destination) return util::Error{util::ErrorString(destination)};

    wallet::CCoinControl coin_control;
    // A pre-signed reveal depends on a stable funding txid.
    coin_control.m_segwit_inputs_only = true;
    coin_control.m_min_depth = 1;
    coin_control.m_signal_bip125_rbf = false;
    coin_control.m_feerate = fee_rate;
    const auto dust_rate{node.getDustRelayFee()};

    std::vector<wallet::CRecipient> recipients;
    CMutableTransaction reveal;
    reveal.vout.emplace_back(0, GetScriptForDestination(*destination));
    const auto return_dust{GetDustThreshold(reveal.vout.front(), dust_rate)};

    CCoinsView empty;
    CCoinsViewCache estimate_coins{&empty};
    for (const auto& script : scripts) {
        WitnessV0ScriptHash script_hash{script};
        CTxOut output{0, GetScriptForDestination(script_hash)};
        output.nValue = std::max(MIN_FUNDING_OUTPUT, GetDustThreshold(output, dust_rate));
        const COutPoint placeholder{Txid{}, static_cast<uint32_t>(reveal.vin.size())};
        estimate_coins.AddCoin(placeholder, Coin{output, 1, false}, /*possible_overwrite=*/false);
        auto& input{reveal.vin.emplace_back(placeholder)};
        input.scriptWitness.stack = {{}, std::vector<unsigned char>(MAX_SIGNATURE_BYTES), ToByteVector(script)};
        recipients.push_back({script_hash, output.nValue, false});
    }

    const CTransaction estimated{reveal};
    const auto extra_weight{CalculateExtraTxWeight(estimated, estimate_coins, g_weight_per_data_byte)};
    const auto sigops{GetTransactionSigOpCost(estimated, estimate_coins, STANDARD_SCRIPT_VERIFY_FLAGS)};
    const auto vsize{GetVirtualTransactionSize(GetTransactionWeight(estimated) + int64_t{extra_weight}, sigops, nBytesPerSigOp)};
    const CAmount reveal_fee{wallet.getMinimumFee(vsize, coin_control, nullptr, nullptr)};
    if (reveal_fee <= 0) return util::Error{_("Fee estimation is unavailable. Enter a manual fee rate.")};
    if (reveal_fee > wallet.getDefaultMaxTxFee()) return util::Error{_("The reveal fee exceeds the wallet fee limit.")};

    CAmount funding_value{0};
    for (const auto& recipient : recipients) funding_value += recipient.nAmount;
    // Distribute any reveal fee shortfall across the data outputs.
    const CAmount extra_value{std::max<CAmount>(0, reveal_fee + return_dust - funding_value)};
    const CAmount output_count{static_cast<CAmount>(recipients.size())};
    for (auto& recipient : recipients) recipient.nAmount += extra_value / output_count;
    recipients.front().nAmount += extra_value % output_count;
    reveal.vout.front().nValue = funding_value + extra_value - reveal_fee;

    int change_position{-1};
    CAmount funding_fee{0};
    const auto funding{wallet.createTransaction(recipients, coin_control, /*sign=*/true, change_position, funding_fee)};
    if (!funding) {
        return util::Error{strprintf(_("Funding requires confirmed SegWit coins: %s"), util::ErrorString(funding))};
    }
    if (funding_fee > wallet.getDefaultMaxTxFee() - reveal_fee) {
        return util::Error{_("The combined fees exceed the wallet fee limit.")};
    }

    for (unsigned int i = 0; i < scripts.size(); ++i) {
        unsigned int index{i};
        if (change_position >= 0 && i >= static_cast<unsigned int>(change_position)) ++index;
        const auto& output{(*funding)->vout.at(index)};
        if (output.scriptPubKey != GetScriptForDestination(recipients[i].dest) || output.nValue != recipients[i].nAmount) {
            return util::Error{_("Unable to match the reveal inputs to their funding outputs.")};
        }

        reveal.vin[i].prevout = COutPoint{(*funding)->GetHash(), index};
    }

    // The padv3 suffix leaves a standard multisig witness but the full script is
    // outside the wallet's multisig signing template. Sign the full P2WSH script.
    const PrecomputedTransactionData tx_data{reveal};
    for (unsigned int i = 0; i < scripts.size(); ++i) {
        auto& input{reveal.vin[i]};
        const auto amount{(*funding)->vout[input.prevout.n].nValue};
        const auto hash{SignatureHash(scripts[i], reveal, i, SIGHASH_ALL, amount, SigVersion::WITNESS_V0, &tx_data)};
        auto& signature{input.scriptWitness.stack[1]};
        if (!control_key.Sign(hash, signature)) return util::Error{_("Unable to sign the BPUB reveal.")};
        signature.push_back(SIGHASH_ALL);
    }
    const CAmount funding_change{change_position >= 0 ? (*funding)->vout.at(change_position).nValue : 0};
    return Publication{*funding, MakeTransactionRef(std::move(reveal)), funding_fee, reveal_fee, funding_change};
}

util::Result<void> CheckAcceptance(interfaces::Node& node, const Publication& publication)
{
    UniValue raw_transactions{UniValue::VARR};
    raw_transactions.push_back(EncodeHexTx(*publication.funding));
    raw_transactions.push_back(EncodeHexTx(*publication.reveal));
    UniValue params{UniValue::VARR};
    params.push_back(std::move(raw_transactions));

    try {
        const auto results{node.executeRpc("testmempoolaccept", params, "")};
        if (!results.isArray() || results.size() != 2) return util::Error{_("Unexpected mempool acceptance result.")};
        for (int i = 0; i < 2; ++i) {
            const auto& result{results[i]};
            if (result["allowed"].isTrue()) continue;
            for (const auto* key : {"package-error", "reject-details", "reject-reason"}) {
                const auto& reason{result[key]};
                if (reason.isStr()) {
                    const auto& text{reason.get_str()};
                    if (text == "package-too-large" || text == "tx-size" ||
                        text.starts_with("package-mempool-limits, package size ")) {
                        return util::Error{_("The encoded image exceeds the node’s size limit for one funding and reveal pair. Choose a smaller image.")};
                    }
                    if (text.starts_with("txn-datacarrier-")) {
                        return util::Error{strprintf(_("The node’s data-carrier policy rejected the BPUB publication (%s). Check the node’s BPUB and data-carrier relay settings."), text)};
                    }
                    return util::Error{i == 0 ? strprintf(_("Funding rejected: %s"), text)
                                              : strprintf(_("Reveal rejected: %s"), text)};
                }
            }
        }
        if (results[0]["allowed"].isTrue() && results[1]["allowed"].isTrue()) return {};
        return util::Error{_("The node did not accept both transactions.")};
    } catch (const UniValue& error) {
        return RpcError(error);
    }
}

void Commit(interfaces::Wallet& wallet, const Publication& publication)
{
    // CommitTransaction writes metadata to the wallet before attempting to relay.
    // Keep the signed reveal with its parent so a restart between commits is recoverable.
    wallet.commitTransaction(publication.funding, {{SAVED_REVEAL, EncodeHexTx(*publication.reveal)}}, {});
    wallet.commitTransaction(publication.reveal, {}, {});
}

bool IsAccepted(interfaces::Wallet& wallet, const Txid& txid)
{
    interfaces::WalletTxStatus status{};
    interfaces::WalletOrderForm order;
    bool in_mempool{false};
    int height{0};
    wallet.getWalletTxDetails(txid.ToUint256(), status, order, in_mempool, height);
    return in_mempool || status.depth_in_main_chain > 0;
}

util::Result<Txid> Retry(interfaces::Wallet& wallet, interfaces::Node& node, const Txid& funding_id)
{
    const auto funding{wallet.getWalletTx(funding_id.ToUint256())};
    const auto entry{funding.value_map.find(SAVED_REVEAL)};
    CMutableTransaction decoded;
    if (!funding.tx || entry == funding.value_map.end() || !DecodeHexTx(decoded, entry->second) ||
        decoded.vin.empty() || decoded.vout.size() != 1 ||
        !std::all_of(decoded.vin.begin(), decoded.vin.end(), [&](const CTxIn& input) {
            return input.prevout.hash == funding_id && input.prevout.n < funding.tx->vout.size();
        })) {
        return util::Error{_("No signed BPUB reveal was found for that funding transaction in this wallet.")};
    }
    CTxDestination destination;
    if (!ExtractDestination(decoded.vout.front().scriptPubKey, destination) || !wallet.isSpendable(destination)) {
        return util::Error{_("The saved reveal does not return funds to this wallet.")};
    }

    const auto reveal{MakeTransactionRef(std::move(decoded))};
    if (IsAccepted(wallet, reveal->GetHash())) return reveal->GetHash();

    std::string error;
    if (!IsAccepted(wallet, funding_id) &&
        node.broadcastTransaction(funding.tx, wallet.getDefaultMaxTxFee(), error) != node::TransactionError::OK) {
        return util::Error{strprintf(_("Funding could not be broadcast: %s"), error)};
    }
    if (!wallet.getWalletTx(reveal->GetHash().ToUint256()).tx) wallet.commitTransaction(reveal, {}, {});
    if (!IsAccepted(wallet, reveal->GetHash()) &&
        node.broadcastTransaction(reveal, wallet.getDefaultMaxTxFee(), error) != node::TransactionError::OK) {
        return util::Error{strprintf(_("Reveal could not be broadcast: %s"), error)};
    }
    return reveal->GetHash();
}
} // namespace bpub
