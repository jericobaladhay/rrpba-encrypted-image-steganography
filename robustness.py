"""
Robustness evaluation for the RRPBA-LSB encrypt-then-hide scheme.

Simulates real-world channel conditions applied to the stego image AFTER embedding:
  - JPEG compression at several quality factors
  - Geometric resizing (downscale then restore to original size)
  - Additive Gaussian noise at several sigma levels

For each condition we report:
  - stego_psnr_db : PSNR of the attacked stego image vs the clean stego image
                    (how much the channel distorted the carrier)
  - lsb_ber_pct   : fraction of embedded LSB bits that changed (steganographic
                    channel corruption, independent of the cipher)
  - pt_ber_pct    : bit error rate of the RECOVERED plaintext after RRPBA
                    decryption (what the end user actually gets; CBC error
                    propagation makes this jump to ~50% once any block is hit)

This isolates the carrier-channel corruption (lsb_ber) from the cipher's
avalanche/error-propagation (pt_ber), which is the honest way to report why a
spatial-domain LSB scheme is confined to lossless transport.
"""

import os
import io
import csv
import numpy as np
from PIL import Image

from rrpba import RRPBA
from stego import embed_lsb, extract_lsb, get_capacity
from metrics import compute_psnr, compute_ber

IMAGE_DIR = "images"
OUTPUT_DIR = "output"
KEY = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
       0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c]
IV = [0x00] * 16

# Embedding rate used for the robustness study (50% keeps a realistic payload
# while leaving headroom; robustness is essentially rate-independent for LSB).
ROBUST_RATE = 0.50

JPEG_QUALITIES = [95, 90, 75, 50]
RESIZE_SCALES = [0.90, 0.75, 0.50]
NOISE_SIGMAS = [1.0, 2.0, 5.0]


def bits_from_bytes(byte_list):
    bits = []
    for byte in byte_list:
        for bit_pos in range(7, -1, -1):
            bits.append((byte >> bit_pos) & 1)
    return bits


def lsb_bits_of_image(pixels, n_bits):
    flat = pixels.flatten()
    return [int(flat[i] & 1) for i in range(n_bits)]


def attack_jpeg(stego_pixels, quality):
    buf = io.BytesIO()
    Image.fromarray(stego_pixels, "RGB").save(buf, format="JPEG", quality=quality)
    buf.seek(0)
    return np.array(Image.open(buf).convert("RGB"), dtype=np.uint8)


def attack_resize(stego_pixels, scale):
    h, w = stego_pixels.shape[:2]
    img = Image.fromarray(stego_pixels, "RGB")
    small = img.resize((max(1, int(w * scale)), max(1, int(h * scale))), Image.BICUBIC)
    restored = small.resize((w, h), Image.BICUBIC)
    return np.array(restored.convert("RGB"), dtype=np.uint8)


def attack_noise(stego_pixels, sigma, seed=0):
    rng = np.random.default_rng(seed)
    noise = rng.normal(0.0, sigma, stego_pixels.shape)
    noisy = stego_pixels.astype(np.float64) + noise
    return np.clip(noisy, 0, 255).astype(np.uint8)


def evaluate_condition(clean_stego_pixels, embedded_bits, ciphertext, orig_len,
                       plaintext, attacked_pixels):
    """Compare an attacked stego image against the clean one and the payload."""
    n_bits = len(embedded_bits)

    stego_psnr = compute_psnr(clean_stego_pixels, attacked_pixels)

    recovered_lsb = lsb_bits_of_image(attacked_pixels, n_bits)
    lsb_errors = sum(1 for a, b in zip(embedded_bits, recovered_lsb) if a != b)
    lsb_ber = 100.0 * lsb_errors / n_bits

    # Rebuild ciphertext bytes from recovered LSBs, decrypt, compare to plaintext
    recovered_bytes = []
    for i in range(0, n_bits, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | (recovered_lsb[i + j] if i + j < n_bits else 0)
        recovered_bytes.append(byte)
    cipher = RRPBA(KEY, IV)
    recovered_plain = cipher.decrypt(recovered_bytes, orig_len)
    pt_ber = compute_ber(plaintext, recovered_plain)

    return {
        "stego_psnr_db": round(stego_psnr, 2),
        "lsb_ber_pct": round(lsb_ber, 4),
        "pt_ber_pct": round(pt_ber, 4),
    }


def run():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    image_files = sorted([f for f in os.listdir(IMAGE_DIR)
                          if f.lower().endswith((".png", ".bmp", ".tiff", ".tif"))])
    if not image_files:
        print(f"ERROR: no images in '{IMAGE_DIR}/'.")
        return

    rows = []
    for img_file in image_files:
        img_path = os.path.join(IMAGE_DIR, img_file)
        img_name = os.path.splitext(img_file)[0]
        cap_bits, _, w, h, ch = get_capacity(img_path)

        payload_bytes_count = ((int(cap_bits * ROBUST_RATE) // 8) // 16) * 16
        rng = np.random.default_rng(42)
        plaintext = [int(x) for x in rng.integers(0, 256, payload_bytes_count)]

        cipher = RRPBA(KEY, IV)
        ciphertext, orig_len = cipher.encrypt(plaintext)

        stego_path = os.path.join(OUTPUT_DIR, f"robust_stego_{img_name}.png")
        cover_pixels, stego_pixels = embed_lsb(img_path, ciphertext, stego_path)
        embedded_bits = bits_from_bytes(ciphertext)

        conditions = [("clean", stego_pixels)]
        for q in JPEG_QUALITIES:
            conditions.append((f"jpeg_q{q}", attack_jpeg(stego_pixels, q)))
        for s in RESIZE_SCALES:
            conditions.append((f"resize_{int(s*100)}pct", attack_resize(stego_pixels, s)))
        for sig in NOISE_SIGMAS:
            conditions.append((f"noise_sigma{sig}", attack_noise(stego_pixels, sig)))

        for cond_name, attacked in conditions:
            res = evaluate_condition(stego_pixels, embedded_bits, ciphertext,
                                     orig_len, plaintext, attacked)
            row = {"image": img_name, "condition": cond_name, **res}
            rows.append(row)
            print(f"{img_name:<12} {cond_name:<16} "
                  f"stegoPSNR={res['stego_psnr_db']:>7} dB  "
                  f"LSB-BER={res['lsb_ber_pct']:>8}%  "
                  f"PT-BER={res['pt_ber_pct']:>8}%")

    csv_path = os.path.join(OUTPUT_DIR, "robustness_results.csv")
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nSaved: {csv_path}")


if __name__ == "__main__":
    run()
