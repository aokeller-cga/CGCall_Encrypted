#ifndef MESSAGEENCRYPTION_H
#define MESSAGEENCRYPTION_H

#include <QByteArray>
#include <QString>

#include <cstdint>
#include <vector>

/**
 * @brief Over-the-air encryption for CGCall frames.
 *
 * Every JS8 frame carries exactly 72 payload bits (12 characters of the
 * 64-character frame alphabet). CGCall encrypts those 72 bits in place with
 * AES-256 in FF1 mode (NIST SP 800-38G format-preserving encryption, radix 2),
 * so an encrypted frame is still exactly one 72-bit frame:
 *
 *   - no hex text, no "ENC1" marker, no IV, and no extra frames are sent;
 *   - templates (OPS, ACK, weather, TEXT) and free text are handled the same
 *     way, because encryption happens after a frame has been packed;
 *   - each frame decrypts on its own, so a lost frame only loses that frame
 *     and the normal receive path (DecodedText) parses the plaintext frame.
 *
 * Encryption is applied right before a frame is handed to the modulator and
 * removed right after the decoder hands a frame back, so the rest of the
 * application only ever sees plaintext frames.
 *
 * Trade-off: FF1 here is deterministic. Sending the exact same frame twice
 * produces the same ciphertext, so a listener can tell that two frames are
 * identical (but not what they say). Frames are not authenticated; the
 * per-template range checks and the TEXT integrity check reject most frames
 * decrypted with the wrong key, but free text decrypted with the wrong key
 * shows up as gibberish.
 */
class MessageEncryption final {
  public:
    /** Bits of payload in one JS8 frame. */
    static constexpr int FrameBits = 72;

    /**
     * Sets the station-wide encryption state. With @p enabled true and a valid
     * 64-hex-character @p keyHex, outgoing frames are encrypted and incoming
     * frames are decrypted. Otherwise frames pass through unchanged.
     */
    static void configure(bool enabled, QString const &keyHex);

    /** True when frames are being encrypted and decrypted. */
    static bool isActive();

    /**
     * Encrypts a 12-character frame with the configured key. Returns the
     * frame unchanged when encryption is off or the frame is not 12 frame
     * alphabet characters.
     */
    static QString encryptFrame(QString const &frame, int i3bits);

    /** Decrypts a received frame; same pass-through rules as encryptFrame. */
    static QString decryptFrame(QString const &frame, int i3bits);

    /** Same as above with an explicit 32-byte key; empty on invalid input. */
    static QString encryptFrame(QString const &frame, int i3bits,
                                QByteArray const &key);
    static QString decryptFrame(QString const &frame, int i3bits,
                                QByteArray const &key);

    /** Parses a 64-character hexadecimal AES-256 key. */
    static bool parseKey(QString const &keyHex, QByteArray *key);

    /**
     * FF1 (NIST SP 800-38G) with AES-256, operating on @p digits in place.
     * Supports radix^ceil(n/2) < 2^56, which covers the 72-bit frames used
     * here and the published NIST AES-256 sample vectors. Returns false on
     * invalid input.
     */
    static bool ff1(QByteArray const &key, QByteArray const &tweak,
                    std::uint32_t radix, std::vector<std::uint32_t> *digits,
                    bool decrypt);
};

#endif
