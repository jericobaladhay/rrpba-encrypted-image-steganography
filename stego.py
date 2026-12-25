"""
LSB Steganography - embed and extract byte payloads in images
"""

import numpy as np
from PIL import Image


def embed_lsb(cover_image_path, payload_bytes, output_path):
    """
    Embed payload bytes into the LSBs of a cover image.
    Returns the stego image as numpy array and saves to output_path.
    """
    img = Image.open(cover_image_path).convert("RGB")
    pixels = np.array(img, dtype=np.uint8)
    flat = pixels.flatten()

    # Convert payload to bitstream
    bits = []
    for byte in payload_bytes:
        for bit_pos in range(7, -1, -1):
            bits.append((byte >> bit_pos) & 1)

    max_capacity = len(flat)
    if len(bits) > max_capacity:
        raise ValueError(
            f"Payload too large: {len(bits)} bits needed, "
            f"{max_capacity} bits available"
        )

    # Embed bits into LSBs
    stego_flat = flat.copy()
    for i, bit in enumerate(bits):
        stego_flat[i] = (stego_flat[i] & 0xFE) | bit

    stego_pixels = stego_flat.reshape(pixels.shape)
    stego_img = Image.fromarray(stego_pixels, "RGB")
    stego_img.save(output_path, "PNG")

    return pixels, stego_pixels


def extract_lsb(stego_image_path, num_bits):
    """
    Extract num_bits from the LSBs of a stego image.
    Returns the extracted bytes.
    """
    img = Image.open(stego_image_path).convert("RGB")
    pixels = np.array(img, dtype=np.uint8)
    flat = pixels.flatten()

    bits = []
    for i in range(num_bits):
        bits.append(flat[i] & 1)

    # Convert bits back to bytes
    result = []
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits):
                byte = (byte << 1) | bits[i + j]
            else:
                byte = byte << 1
        result.append(byte)

    return result


def get_capacity(image_path):
    """Get maximum embedding capacity in bits and bytes for an image."""
    img = Image.open(image_path).convert("RGB")
    w, h = img.size
    channels = 3  # RGB
    cap_bits = w * h * channels
    cap_bytes = cap_bits // 8
    return cap_bits, cap_bytes, w, h, channels
