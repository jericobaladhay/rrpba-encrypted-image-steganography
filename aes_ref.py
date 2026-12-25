"""
Standard AES-128 reference implementation (pure Python), 10 rounds with
MixColumns. Provided ONLY as an apples-to-apples baseline for benchmarking the
round-reduced, MixColumns-free RRPBA against a same-language, same-style cipher.
Both are unoptimized reference code, so relative timing reflects the algorithmic
difference (round count + MixColumns removal), not implementation tuning.

Verified against the FIPS-197 test vector.
"""

from rrpba import S_BOX, expand_key, u32, shr

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11b
    return a & 0xff


def _mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        b >>= 1
        a = _xtime(a)
    return p & 0xff


class AES128:
    BLOCK_SIZE = 16
    ROUNDS = 10

    def __init__(self, key_bytes, iv_bytes=None):
        # Reuse RRPBA's standard AES key expansion (identical schedule for 128-bit)
        self.round_keys = expand_key(key_bytes, self.ROUNDS)
        self.iv = list(iv_bytes) if iv_bytes is not None else [0] * 16

    def _add_round_key(self, state, rk_words):
        rk = []
        for w in rk_words:
            rk.extend([shr(w, 24), shr(w, 16) & 0xff, shr(w, 8) & 0xff, w & 0xff])
        # state is column-major 16 bytes; round key words are columns
        return [state[i] ^ rk[i] for i in range(16)]

    def _sub_bytes(self, state):
        return [S_BOX[b] for b in state]

    def _shift_rows(self, s):
        # state indexed as s[row + 4*col]
        out = [0] * 16
        for r in range(4):
            for c in range(4):
                out[r + 4 * c] = s[r + 4 * ((c + r) % 4)]
        return out

    def _mix_columns(self, s):
        out = [0] * 16
        for c in range(4):
            col = s[4 * c:4 * c + 4]
            out[4 * c + 0] = _mul(col[0], 2) ^ _mul(col[1], 3) ^ col[2] ^ col[3]
            out[4 * c + 1] = col[0] ^ _mul(col[1], 2) ^ _mul(col[2], 3) ^ col[3]
            out[4 * c + 2] = col[0] ^ col[1] ^ _mul(col[2], 2) ^ _mul(col[3], 3)
            out[4 * c + 3] = _mul(col[0], 3) ^ col[1] ^ col[2] ^ _mul(col[3], 2)
        return out

    def encrypt_block(self, block16):
        # column-major state
        state = list(block16)
        state = self._add_round_key(state, self.round_keys[0:4])
        for rnd in range(1, self.ROUNDS):
            state = self._sub_bytes(state)
            state = self._shift_rows(state)
            state = self._mix_columns(state)
            state = self._add_round_key(state, self.round_keys[4 * rnd:4 * rnd + 4])
        state = self._sub_bytes(state)
        state = self._shift_rows(state)
        state = self._add_round_key(state, self.round_keys[4 * self.ROUNDS:4 * self.ROUNDS + 4])
        return state

    def encrypt(self, plaintext_bytes):
        original_len = len(plaintext_bytes)
        padded = list(plaintext_bytes)
        while len(padded) % 16 != 0:
            padded.append(0)
        out = []
        prev = list(self.iv)
        for b in range(len(padded) // 16):
            blk = padded[b * 16:b * 16 + 16]
            xored = [blk[i] ^ prev[i] for i in range(16)]
            enc = self.encrypt_block(xored)
            prev = enc
            out.extend(enc)
        return out, original_len


if __name__ == "__main__":
    key = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
           0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]
    pt = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
          0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
    aes = AES128(key)  # IV=0, single block => ECB-equivalent for this vector
    ct = aes.encrypt_block(pt)
    hexct = ''.join(f'{b:02x}' for b in ct)
    print("AES-128 ciphertext:", hexct)
    print("FIPS-197 expected : 69c4e0d86a7b0430d8cdb78070b4c55a")
    print("Match:", hexct == "69c4e0d86a7b0430d8cdb78070b4c55a")
