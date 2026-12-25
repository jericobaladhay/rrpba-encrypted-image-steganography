"""
RRPBA + LSB Steganography Experiment Runner
Runs all experimental conditions and outputs formatted tables.

Usage:
    1. Place test images (PNG format) in the 'images/' folder
    2. Run: python run_experiments.py
    3. Results are printed as formatted tables and saved to results.csv
"""

import os
import csv
import time
import random
from rrpba import RRPBA
from stego import embed_lsb, extract_lsb, get_capacity
from metrics import compute_mse, compute_psnr, compute_ssim, compute_ber

# ============================================================
# CONFIGURATION
# ============================================================

IMAGE_DIR = "images"
OUTPUT_DIR = "output"
EMBEDDING_RATES = [0.25, 0.50, 0.75, 1.00]

# RRPBA key (128-bit) - fixed for reproducibility
KEY = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
       0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c]

# IV (16 bytes, all zeros for simplicity)
IV = [0x00] * 16


def run_experiments():
    """Run all experimental conditions."""
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # Find test images
    image_files = sorted([
        f for f in os.listdir(IMAGE_DIR)
        if f.lower().endswith(('.png', '.bmp', '.tiff', '.tif'))
    ])

    if not image_files:
        print(f"ERROR: No images found in '{IMAGE_DIR}/' folder.")
        print("Please place your test images (PNG format) in that folder.")
        print("Download from: https://sipi.usc.edu/database/database.php?volume=misc")
        return

    print(f"Found {len(image_files)} test image(s): {image_files}")
    print("=" * 80)

    # Results storage
    all_results = []

    for img_file in image_files:
        img_path = os.path.join(IMAGE_DIR, img_file)
        img_name = os.path.splitext(img_file)[0]

        # Get capacity info
        cap_bits, cap_bytes, w, h, channels = get_capacity(img_path)
        print(f"\n{'=' * 60}")
        print(f"Image: {img_name} ({w}x{h}, {channels} channels)")
        print(f"Max capacity: {cap_bits:,} bits ({cap_bytes:,} bytes)")
        print(f"{'=' * 60}")

        for rate in EMBEDDING_RATES:
            # Calculate payload size for this embedding rate
            # payload_bits = total available LSBs * rate
            payload_bits = int(cap_bits * rate)
            # Ensure payload aligns to 16-byte (128-bit) block boundary for RRPBA
            payload_bytes_count = (payload_bits // 8)
            # Align to 16-byte blocks (RRPBA block size)
            payload_bytes_count = (payload_bytes_count // 16) * 16
            if payload_bytes_count == 0:
                payload_bytes_count = 16

            print(f"\n  Rate: {rate*100:.0f}% | Payload: {payload_bytes_count:,} bytes")

            # Generate random plaintext
            random.seed(42 + int(rate * 100))  # deterministic per rate
            plaintext = [random.randint(0, 255) for _ in range(payload_bytes_count)]

            # Step 1: Encrypt with RRPBA
            cipher = RRPBA(KEY, IV)
            t_start = time.perf_counter()
            ciphertext, orig_len = cipher.encrypt(plaintext)
            t_encrypt = time.perf_counter() - t_start

            # Step 2: Embed into cover image
            stego_path = os.path.join(OUTPUT_DIR, f"stego_{img_name}_{int(rate*100)}.png")
            t_start = time.perf_counter()
            cover_pixels, stego_pixels = embed_lsb(img_path, ciphertext, stego_path)
            t_embed = time.perf_counter() - t_start

            # Step 3: Compute image quality metrics
            psnr = compute_psnr(cover_pixels, stego_pixels)
            mse = compute_mse(cover_pixels, stego_pixels)
            ssim = compute_ssim(cover_pixels, stego_pixels)

            # Step 4: Extract from stego image
            t_start = time.perf_counter()
            extracted_bits = len(ciphertext) * 8
            extracted_bytes = extract_lsb(stego_path, extracted_bits)
            t_extract = time.perf_counter() - t_start

            # Step 5: Decrypt with RRPBA
            cipher2 = RRPBA(KEY, IV)
            t_start = time.perf_counter()
            recovered = cipher2.decrypt(extracted_bytes, orig_len)
            t_decrypt = time.perf_counter() - t_start

            # Step 6: Compute BER
            ber = compute_ber(plaintext, recovered)

            # Store results
            result = {
                'image': img_name,
                'rate': f"{rate*100:.0f}%",
                'payload_bytes': payload_bytes_count,
                'psnr_db': round(psnr, 2),
                'mse': round(mse, 6),
                'ssim': round(ssim, 6),
                'ber_pct': round(ber, 4),
                'encrypt_ms': round(t_encrypt * 1000, 2),
                'embed_ms': round(t_embed * 1000, 2),
                'extract_ms': round(t_extract * 1000, 2),
                'decrypt_ms': round(t_decrypt * 1000, 2),
            }
            all_results.append(result)

            # Print individual result
            print(f"    PSNR: {result['psnr_db']:.2f} dB | "
                  f"MSE: {result['mse']:.6f} | "
                  f"SSIM: {result['ssim']:.6f} | "
                  f"BER: {result['ber_pct']:.4f}%")

    # ============================================================
    # OUTPUT FORMATTED TABLES
    # ============================================================

    print("\n\n" + "=" * 80)
    print("TABLE RESULTS (copy-paste into paper)")
    print("=" * 80)

    # Table 1: PSNR
    print("\n--- Table: PSNR (dB) ---")
    print(f"{'Image':<15} {'25%':>10} {'50%':>10} {'75%':>10} {'100%':>10}")
    print("-" * 55)
    for img_file in image_files:
        img_name = os.path.splitext(img_file)[0]
        row = [r for r in all_results if r['image'] == img_name]
        if len(row) == 4:
            print(f"{img_name:<15} {row[0]['psnr_db']:>10.2f} {row[1]['psnr_db']:>10.2f} "
                  f"{row[2]['psnr_db']:>10.2f} {row[3]['psnr_db']:>10.2f}")

    # Table 2: MSE
    print("\n--- Table: MSE ---")
    print(f"{'Image':<15} {'25%':>10} {'50%':>10} {'75%':>10} {'100%':>10}")
    print("-" * 55)
    for img_file in image_files:
        img_name = os.path.splitext(img_file)[0]
        row = [r for r in all_results if r['image'] == img_name]
        if len(row) == 4:
            print(f"{img_name:<15} {row[0]['mse']:>10.6f} {row[1]['mse']:>10.6f} "
                  f"{row[2]['mse']:>10.6f} {row[3]['mse']:>10.6f}")

    # Table 3: SSIM
    print("\n--- Table: SSIM ---")
    print(f"{'Image':<15} {'25%':>10} {'50%':>10} {'75%':>10} {'100%':>10}")
    print("-" * 55)
    for img_file in image_files:
        img_name = os.path.splitext(img_file)[0]
        row = [r for r in all_results if r['image'] == img_name]
        if len(row) == 4:
            print(f"{img_name:<15} {row[0]['ssim']:>10.6f} {row[1]['ssim']:>10.6f} "
                  f"{row[2]['ssim']:>10.6f} {row[3]['ssim']:>10.6f}")

    # Table 4: BER
    print("\n--- Table: BER (%) ---")
    print(f"{'Image':<15} {'25%':>10} {'50%':>10} {'75%':>10} {'100%':>10}")
    print("-" * 55)
    for img_file in image_files:
        img_name = os.path.splitext(img_file)[0]
        row = [r for r in all_results if r['image'] == img_name]
        if len(row) == 4:
            print(f"{img_name:<15} {row[0]['ber_pct']:>10.4f} {row[1]['ber_pct']:>10.4f} "
                  f"{row[2]['ber_pct']:>10.4f} {row[3]['ber_pct']:>10.4f}")

    # Table 5: Capacity
    print("\n--- Table: Embedding Capacity ---")
    print(f"{'Image':<15} {'Dimensions':>12} {'Channels':>10} {'Capacity (bits)':>16} "
          f"{'Capacity (bytes)':>17} {'bpp':>6}")
    print("-" * 80)
    for img_file in image_files:
        img_name = os.path.splitext(img_file)[0]
        img_path = os.path.join(IMAGE_DIR, img_file)
        cap_bits, cap_bytes, w, h, ch = get_capacity(img_path)
        bpp = ch  # 1-bit LSB per channel
        print(f"{img_name:<15} {w}x{h:>5} {ch:>10} {cap_bits:>16,} "
              f"{cap_bytes:>17,} {bpp:>6.1f}")

    # Save to CSV
    csv_path = os.path.join(OUTPUT_DIR, "results.csv")
    with open(csv_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=all_results[0].keys())
        writer.writeheader()
        writer.writerows(all_results)
    print(f"\nResults saved to: {csv_path}")


if __name__ == "__main__":
    run_experiments()
