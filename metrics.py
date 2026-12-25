"""
Image quality and extraction accuracy metrics
"""

import numpy as np


def compute_mse(cover, stego):
    """Compute Mean Squared Error between two images (numpy arrays)."""
    return np.mean((cover.astype(np.float64) - stego.astype(np.float64)) ** 2)


def compute_psnr(cover, stego):
    """Compute Peak Signal-to-Noise Ratio in dB."""
    mse = compute_mse(cover, stego)
    if mse == 0:
        return float('inf')
    max_pixel = 255.0
    return 10 * np.log10((max_pixel ** 2) / mse)


def compute_ssim(cover, stego):
    """Compute Structural Similarity Index."""
    try:
        from skimage.metrics import structural_similarity
        # Convert to float for SSIM computation
        return structural_similarity(
            cover, stego, channel_axis=2, data_range=255
        )
    except ImportError:
        # Fallback: simplified SSIM
        print("WARNING: scikit-image not found, using simplified SSIM")
        return _simplified_ssim(cover, stego)


def _simplified_ssim(img1, img2):
    """Simplified SSIM for fallback when scikit-image is unavailable."""
    C1 = (0.01 * 255) ** 2
    C2 = (0.03 * 255) ** 2
    img1 = img1.astype(np.float64)
    img2 = img2.astype(np.float64)
    mu1 = np.mean(img1)
    mu2 = np.mean(img2)
    sigma1_sq = np.var(img1)
    sigma2_sq = np.var(img2)
    sigma12 = np.mean((img1 - mu1) * (img2 - mu2))
    ssim = ((2 * mu1 * mu2 + C1) * (2 * sigma12 + C2)) / \
           ((mu1**2 + mu2**2 + C1) * (sigma1_sq + sigma2_sq + C2))
    return ssim


def compute_ber(original_bytes, recovered_bytes):
    """Compute Bit Error Rate between original and recovered byte sequences."""
    if len(original_bytes) != len(recovered_bytes):
        # Truncate to shorter length for comparison
        min_len = min(len(original_bytes), len(recovered_bytes))
        original_bytes = original_bytes[:min_len]
        recovered_bytes = recovered_bytes[:min_len]

    total_bits = len(original_bytes) * 8
    error_bits = 0

    for o, r in zip(original_bytes, recovered_bytes):
        xor = o ^ r
        error_bits += bin(xor).count('1')

    return (error_bits / total_bits) * 100 if total_bits > 0 else 0.0
