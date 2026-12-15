#include "JS8_Main/MessageEncryption.h"

#include "JS8_Main/Varicode.h"

#include <QRegularExpression>

#include <array>
#include <cmath>
#include <cstring>
#include <memory>

#include <openssl/evp.h>

namespace {
constexpr int keyBytes = 32;

// The first 64 characters of the frame alphabet; must match JS8::encode().
constexpr char frameAlphabet[] =
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-+";

bool g_enabled = false;
QByteArray g_key;

using CipherContext =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

using Block = std::array<unsigned char, 16>;

/** Single-block AES-256 encryption (the CIPH function of SP 800-38G). */
class Aes256 {
  public:
    explicit Aes256(QByteArray const &key)
        : context_{EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free} {
        ok_ = context_ && key.size() == keyBytes &&
              EVP_EncryptInit_ex(
                  context_.get(), EVP_aes_256_ecb(), nullptr,
                  reinterpret_cast<unsigned char const *>(key.constData()),
                  nullptr) == 1 &&
              EVP_CIPHER_CTX_set_padding(context_.get(), 0) == 1;
    }

    bool ok() const { return ok_; }

    bool encrypt(Block const &in, Block *out) {
        int written = 0;
        return EVP_EncryptUpdate(context_.get(), out->data(), &written,
                                 in.data(), 16) == 1 &&
               written == 16;
    }

  private:
    CipherContext context_;
    bool ok_ = false;
};

/** Appends @p value as a big-endian integer of @p bytes bytes. */
void appendBigEndian(QByteArray *out, std::uint64_t value, int bytes) {
    for (int i = bytes - 1; i >= 0; --i) {
        out->append(static_cast<char>(i >= 8 ? 0 : (value >> (8 * i)) & 0xFF));
    }
}

/** NUM_radix(X) for X[begin, begin + count). */
std::uint64_t numRadix(std::vector<std::uint32_t> const &x, std::size_t begin,
                       std::size_t count, std::uint32_t radix) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < count; ++i) {
        value = value * radix + x[begin + i];
    }
    return value;
}

/** STR^m_radix(value). */
std::vector<std::uint32_t> strRadix(std::uint64_t value, std::size_t m,
                                    std::uint32_t radix) {
    std::vector<std::uint32_t> out(m, 0);
    for (std::size_t i = 0; i < m; ++i) {
        out[m - 1 - i] = static_cast<std::uint32_t>(value % radix);
        value /= radix;
    }
    return out;
}

std::uint64_t powRadix(std::uint32_t radix, std::size_t m) {
    std::uint64_t value = 1;
    for (std::size_t i = 0; i < m; ++i) {
        value *= radix;
    }
    return value;
}

/** Converts a 12-character frame into 72 bits, most significant first. */
bool frameToBits(QString const &frame, std::vector<std::uint32_t> *bits) {
    if (frame.size() != 12) {
        return false;
    }
    bits->clear();
    bits->reserve(MessageEncryption::FrameBits);
    for (QChar const ch : frame) {
        char const *pos = nullptr;
        if (ch.unicode() < 128 && ch.unicode() != 0) {
            pos = std::strchr(frameAlphabet, static_cast<char>(ch.unicode()));
        }
        if (!pos) {
            return false;
        }
        int const value = static_cast<int>(pos - frameAlphabet);
        for (int b = 5; b >= 0; --b) {
            bits->push_back((value >> b) & 1);
        }
    }
    return true;
}

QString bitsToFrame(std::vector<std::uint32_t> const &bits) {
    QString frame;
    frame.reserve(12);
    for (int c = 0; c < 12; ++c) {
        int value = 0;
        for (int b = 0; b < 6; ++b) {
            value = (value << 1) | static_cast<int>(bits[c * 6 + b]);
        }
        frame.append(QLatin1Char(frameAlphabet[value]));
    }
    return frame;
}

/**
 * The tweak binds the ciphertext to the frame layout. The JS8CallData flag is
 * sent in the clear (it is part of the i3 bits, not the 72-bit payload), so
 * both ends agree on it. First/last flags are left out so that typeahead and
 * end-of-message handling can still adjust them after a frame is built.
 */
QByteArray frameTweak(int i3bits) {
    QByteArray tweak;
    tweak.append(static_cast<char>(0x01)); // format version
    tweak.append(static_cast<char>(
        (i3bits & Varicode::JS8CallData) == Varicode::JS8CallData ? 1 : 0));
    return tweak;
}

QString transformFrame(QString const &frame, int i3bits, QByteArray const &key,
                       bool decrypt) {
    std::vector<std::uint32_t> bits;
    if (key.size() != keyBytes || !frameToBits(frame, &bits) ||
        !MessageEncryption::ff1(key, frameTweak(i3bits), 2, &bits, decrypt)) {
        return QString{};
    }
    return bitsToFrame(bits);
}
} // namespace

bool MessageEncryption::parseKey(QString const &keyHex, QByteArray *key) {
    static QRegularExpression const re(QStringLiteral("^[0-9A-Fa-f]{64}$"));
    auto const trimmed = keyHex.trimmed();
    if (!re.match(trimmed).hasMatch()) {
        return false;
    }
    if (key) {
        *key = QByteArray::fromHex(trimmed.toLatin1());
    }
    return true;
}

void MessageEncryption::configure(bool enabled, QString const &keyHex) {
    QByteArray key;
    g_enabled = enabled && parseKey(keyHex, &key);
    g_key = g_enabled ? key : QByteArray{};
}

bool MessageEncryption::isActive() { return g_enabled; }

QString MessageEncryption::encryptFrame(QString const &frame, int i3bits) {
    auto const out = g_enabled ? encryptFrame(frame, i3bits, g_key) : QString{};
    return out.isEmpty() ? frame : out;
}

QString MessageEncryption::decryptFrame(QString const &frame, int i3bits) {
    auto const out =
        g_enabled ? decryptFrame(frame.trimmed(), i3bits, g_key) : QString{};
    return out.isEmpty() ? frame : out;
}

QString MessageEncryption::encryptFrame(QString const &frame, int i3bits,
                                        QByteArray const &key) {
    return transformFrame(frame, i3bits, key, false);
}

QString MessageEncryption::decryptFrame(QString const &frame, int i3bits,
                                        QByteArray const &key) {
    return transformFrame(frame, i3bits, key, true);
}

// FF1 as specified in NIST SP 800-38G, Algorithms 7 (encrypt) and 8 (decrypt).
bool MessageEncryption::ff1(QByteArray const &key, QByteArray const &tweak,
                            std::uint32_t radix,
                            std::vector<std::uint32_t> *digits, bool decrypt) {
    if (!digits || radix < 2 || radix > 256) {
        return false;
    }

    auto &x = *digits;
    std::size_t const n = x.size();
    std::size_t const u = n / 2;
    std::size_t const v = n - u;
    std::size_t const t = static_cast<std::size_t>(tweak.size());

    if (n < 2 || v * std::log2(static_cast<double>(radix)) >= 56.0) {
        return false; // halves must fit in 64-bit arithmetic
    }
    for (auto const d : x) {
        if (d >= radix) {
            return false;
        }
    }

    Aes256 aes(key);
    if (!aes.ok()) {
        return false;
    }

    // b = ceil(ceil(v * log2(radix)) / 8)
    std::size_t bitsV = 0;
    if ((radix & (radix - 1)) == 0) {
        bitsV = v * static_cast<std::size_t>(std::log2(radix));
    } else {
        bitsV = static_cast<std::size_t>(
            std::ceil(v * std::log2(static_cast<double>(radix))));
    }
    std::size_t const b = (bitsV + 7) / 8;
    std::size_t const d = 4 * ((b + 3) / 4) + 4;
    if (d > 16) {
        return false; // only one PRF block of output is needed here
    }

    QByteArray p;
    p.append(static_cast<char>(1));
    p.append(static_cast<char>(2));
    p.append(static_cast<char>(1));
    appendBigEndian(&p, radix, 3);
    p.append(static_cast<char>(10));
    p.append(static_cast<char>(u % 256));
    appendBigEndian(&p, n, 4);
    appendBigEndian(&p, t, 4);

    std::vector<std::uint32_t> a(x.begin(), x.begin() + u);
    std::vector<std::uint32_t> bHalf(x.begin() + u, x.end());

    std::size_t const pad = (16 - ((t + b + 1) % 16)) % 16;

    for (int step = 0; step < 10; ++step) {
        int const i = decrypt ? 9 - step : step;

        // In decryption the PRF input is built from A instead of B.
        auto const &prfHalf = decrypt ? a : bHalf;

        QByteArray q = tweak;
        q.append(QByteArray(static_cast<int>(pad), '\0'));
        q.append(static_cast<char>(i));
        appendBigEndian(&q, numRadix(prfHalf, 0, prfHalf.size(), radix),
                        static_cast<int>(b));

        // R = PRF(P || Q): CBC-MAC with a zero IV.
        QByteArray const pq = p + q;
        Block r{};
        for (int off = 0; off < pq.size(); off += 16) {
            Block in{};
            for (int k = 0; k < 16; ++k) {
                in[k] = r[k] ^ static_cast<unsigned char>(pq.at(off + k));
            }
            if (!aes.encrypt(in, &r)) {
                return false;
            }
        }

        // y = NUM(S) where S is the first d bytes of R; we only need
        // y mod radix^m, which we fold in byte by byte.
        std::size_t const m = (i % 2 == 0) ? u : v;
        std::uint64_t const modulus = powRadix(radix, m);
        std::uint64_t y = 0;
        for (std::size_t k = 0; k < d; ++k) {
            y = ((y << 8) | r[k]) % modulus;
        }

        if (!decrypt) {
            std::uint64_t const c =
                (numRadix(a, 0, a.size(), radix) + y) % modulus;
            a = bHalf;
            bHalf = strRadix(c, m, radix);
        } else {
            std::uint64_t const numB = numRadix(bHalf, 0, bHalf.size(), radix);
            std::uint64_t const c = (numB + modulus - y) % modulus;
            bHalf = a;
            a = strRadix(c, m, radix);
        }
    }

    x.assign(a.begin(), a.end());
    x.insert(x.end(), bHalf.begin(), bHalf.end());
    return true;
}
